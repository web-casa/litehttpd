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
#include "htaccess_exec_cache.h"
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
void mod_htaccess_test_prime(lsi_session_t *session, htaccess_directive_t *dirs);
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

TEST(Track40LscacheBridge, CacheLookupLiteMageAndLiteSpeedContainerRoundTrip)
{
    const char *ht = "<LiteSpeed>\n"
                     "    CacheLookup public on\n"
                     "    LiteMage on\n"
                     "</LiteSpeed>\n";
    htaccess_parse_diag_t diag = {};
    htaccess_directive_t *dirs = nullptr;
    ASSERT_EQ(htaccess_parse_ex(ht, strlen(ht), "test/.htaccess", &dirs, &diag), HTACCESS_PARSE_OK);
    EXPECT_EQ(diag.hard_errors, 0);
    EXPECT_EQ(diag.unknown_directives, 0);
    ASSERT_NE(dirs, nullptr);
    EXPECT_EQ(dirs->type, DIR_CACHE_LOOKUP);
    EXPECT_STREQ(dirs->value, "public on");
    ASSERT_NE(dirs->next, nullptr);
    EXPECT_EQ(dirs->next->type, DIR_LITEMAGE);
    EXPECT_STREQ(dirs->next->value, "on");

    EXPECT_EQ(cache_bridge_should_disable_lookup(dirs), 0);

    char *printed = htaccess_print(dirs);
    ASSERT_NE(printed, nullptr);
    EXPECT_NE(strstr(printed, "CacheLookup public on"), nullptr);
    EXPECT_NE(strstr(printed, "LiteMage on"), nullptr);
    free(printed);
    htaccess_directives_free(dirs);

    /* Parent CacheLookup off overridden by child CacheLookup on -> not disabled */
    const char *override_ht = "CacheLookup off\nCacheLookup on\n";
    htaccess_directive_t *ov_dirs = parse_str(override_ht);
    ASSERT_NE(ov_dirs, nullptr);
    EXPECT_EQ(cache_bridge_should_disable_lookup(ov_dirs), 0);
    htaccess_directives_free(ov_dirs);

    /* CacheEngine off disables lookup */
    const char *off_ht = "CacheEngine off\n";
    htaccess_directive_t *off_dirs = parse_str(off_ht);
    ASSERT_NE(off_dirs, nullptr);
    EXPECT_EQ(cache_bridge_should_disable_lookup(off_dirs), 1);
    htaccess_directives_free(off_dirs);
}

TEST(Track40LscacheBridge, HookPriorityAndZeroCrossUserBleedEsiGuard)
{
    mock_lsiapi::reset_global_state();
    ASSERT_EQ(litehttpd_htaccess.init_pf(&litehttpd_htaccess), LSI_OK);

    lsi_callback_pf uri_early_cb = nullptr;
    lsi_callback_pf uri_main_cb = nullptr;
    lsi_callback_pf rcvd_hdr_cb = nullptr;
    short uri_early_prio = 0;
    short uri_main_prio = 0;
    short rcvd_hdr_prio = 0;
    for (const lsi_serverhook_t *h = litehttpd_htaccess.serverhook; h && h->cb; ++h) {
        if (h->index == LSI_HKPT_URI_MAP && h->priority < LSI_HOOK_FIRST) {
            uri_early_cb = h->cb;
            uri_early_prio = h->priority;
        } else if (h->index == LSI_HKPT_URI_MAP && h->priority > LSI_HOOK_NORMAL) {
            uri_main_cb = h->cb;
            uri_main_prio = h->priority;
        }
        if (h->index == LSI_HKPT_RCVD_RESP_HEADER) {
            rcvd_hdr_cb = h->cb;
            rcvd_hdr_prio = h->priority;
        }
    }
    /* Early hook must precede mod_cache (-10) & ModSecurity (10); main URI_MAP hook
     * must follow ModSecurity (10); RCVD_RESP_HEADER must precede createEntry (31). */
    ASSERT_NE(uri_early_cb, nullptr);
    EXPECT_LT(uri_early_prio, LSI_HOOK_FIRST);
    ASSERT_NE(uri_main_cb, nullptr);
    EXPECT_GT(uri_main_prio, LSI_HOOK_NORMAL);
    ASSERT_NE(rcvd_hdr_cb, nullptr);
    EXPECT_LT(rcvd_hdr_prio, LSI_HOOK_LAST + 1);

    /* 1. EsiEnable On + CacheEnable public -> sets modcache=0 AND forces no-cache in
     * RCVD_RESP_HEADER */
    {
        MockSession s;
        const char *ht = "EsiEnable On\nCacheEnable public\n";
        htaccess_directive_t *dirs = parse_str(ht);
        ASSERT_NE(dirs, nullptr);
        mod_htaccess_test_prime(s.handle(), dirs);
        EXPECT_EQ(s.get_env_var("modcache"), "0");

        lsi_param_t p = {};
        p.session = s.handle();
        EXPECT_EQ(rcvd_hdr_cb(&p), LSI_OK);
        EXPECT_EQ(s.get_response_header("X-LiteSpeed-Cache-Control"), "no-cache");
    }

    /* 2. Backend LSCache plugin emits public,max-age=3600,esi=on -> downgraded to no-cache */
    {
        MockSession s;
        s.add_response_header("X-LiteSpeed-Cache-Control", "public,max-age=3600,esi=on");
        lsi_param_t p = {};
        p.session = s.handle();
        EXPECT_EQ(rcvd_hdr_cb(&p), LSI_OK);
        EXPECT_EQ(s.get_response_header("X-LiteSpeed-Cache-Control"), "no-cache");
    }

    /* 3. Quoted [E="cache-vary:a,b,P"] allowed while quoted [E="HTTP_PROXY:evil"] blocked */
    {
        const char *good_rw =
            "RewriteEngine On\n"
            "RewriteRule .* - "
            "[E=Cache-Control:max-age=360,E=\"cache-vary:xf_style_id,xf_language_id,P\"]\n";
        htaccess_directive_t *gd = parse_str(good_rw);
        ASSERT_NE(gd, nullptr);
        int out_len = 0;
        char *txt = rebuild_rewrite_text(gd, &out_len);
        ASSERT_NE(txt, nullptr);
        EXPECT_NE(strstr(txt, "cache-vary:xf_style_id,xf_language_id,P"), nullptr);
        free(txt);
        htaccess_directives_free(gd);

        const char *bad_rw = "RewriteEngine On\n"
                             "RewriteRule .* - [E=\"HTTP_PROXY:http://evil.example\"]\n";
        htaccess_directive_t *bd = parse_str(bad_rw);
        ASSERT_NE(bd, nullptr);
        char *bad_txt = rebuild_rewrite_text(bd, &out_len);
        EXPECT_TRUE(bad_txt == nullptr || strstr(bad_txt, "HTTP_PROXY") == nullptr);
        free(bad_txt);
        htaccess_directives_free(bd);

        EXPECT_EQ(htaccess_env_is_blacklisted("Cache-Control"), 0);
        EXPECT_EQ(htaccess_env_is_blacklisted("cache-vary"), 0);
        EXPECT_EQ(htaccess_env_is_blacklisted("cache-key-mod"), 0);
        EXPECT_EQ(htaccess_env_is_blacklisted("no-gzip"), 0);
        EXPECT_EQ(htaccess_env_is_blacklisted("EVIL-HYPHEN"), 1);
    }

    /* 4. Rewrite env cache-control containing esi=on also downgraded to no-cache + modcache=0 */
    {
        MockSession s;
        s.add_env_var("cache-control", "public,max-age=360,esi=on");
        lsi_param_t p = {};
        p.session = s.handle();
        EXPECT_EQ(rcvd_hdr_cb(&p), LSI_OK);
        EXPECT_EQ(s.get_response_header("X-LiteSpeed-Cache-Control"), "no-cache");
        EXPECT_EQ(s.get_env_var("cache-control"), "no-cache");
        EXPECT_EQ(s.get_env_var("modcache"), "0");
    }

    mod_htaccess_cleanup(&litehttpd_htaccess);
}

TEST(Track40LscacheBridge, CodexReviewGrammarOptOutAndAllowOverride)
{
    mock_lsiapi::reset_global_state();
    ASSERT_EQ(litehttpd_htaccess.init_pf(&litehttpd_htaccess), LSI_OK);

    lsi_callback_pf rcvd_hdr_cb = nullptr;
    lsi_callback_pf send_hdr_cb = nullptr;
    for (const lsi_serverhook_t *h = litehttpd_htaccess.serverhook; h && h->cb; ++h) {
        if (h->index == LSI_HKPT_RCVD_RESP_HEADER)
            rcvd_hdr_cb = h->cb;
        if (h->index == LSI_HKPT_SEND_RESP_HEADER)
            send_hdr_cb = h->cb;
    }
    ASSERT_NE(rcvd_hdr_cb, nullptr);
    ASSERT_NE(send_hdr_cb, nullptr);

    /* 1. OLS flag grammar validation: mid-value quote smuggling, unclosed quotes,
     * escaped-quote breaks, and [Proxy]/[P=1] rejected while [PT] allowed. */
    const char *bad_rules[] = {
        "RewriteEngine On\nRewriteRule ^ http://169.254.169.254/ [E=FOO:\"bar,P]\n",
        "RewriteEngine On\nRewriteRule ^ http://169.254.169.254/ [E=FOO:a\"b,P\"c]\n",
        "RewriteEngine On\nRewriteRule .* - [E=\"FOO:\\\"bar,P\\\"\"]\n",
        "RewriteEngine On\nRewriteRule .* - [E=OK:1,P=1]\n",
        "RewriteEngine On\nRewriteRule .* - [E=\"UNCLOSED:1]\n",
    };
    for (const char *rule : bad_rules) {
        htaccess_directive_t *d = parse_str(rule);
        if (d) {
            int out_len = 0;
            char *txt = rebuild_rewrite_text(d, &out_len);
            EXPECT_EQ(txt, nullptr) << "Expected unsafe rule to be dropped: " << rule;
            free(txt);
            htaccess_directives_free(d);
        }
    }
    {
        htaccess_directive_t *pt = parse_str("RewriteEngine On\nRewriteRule .* /target [PT,L]\n");
        ASSERT_NE(pt, nullptr);
        int out_len = 0;
        char *txt = rebuild_rewrite_text(pt, &out_len);
        ASSERT_NE(txt, nullptr);
        EXPECT_NE(strstr(txt, "[PT,L]"), nullptr);
        free(txt);
        htaccess_directives_free(pt);
    }

    /* 2. Upstream backend X-LiteSpeed-Cache-Control: public,esi=on & esi="on" veto preserved
     * even when CacheEnable public is active (both RCVD_RESP_HEADER and SEND_RESP_HEADER). */
    for (const char *hdr : {"public,esi=on", "public,max-age=60,esi=\"on\""}) {
        MockSession s;
        s.add_response_header("X-LiteSpeed-Cache-Control", hdr);
        htaccess_directive_t *dirs = parse_str("CacheEnable public\n");
        ASSERT_NE(dirs, nullptr);
        mod_htaccess_test_prime(s.handle(), dirs);
        lsi_param_t p = {};
        p.session = s.handle();
        EXPECT_EQ(rcvd_hdr_cb(&p), LSI_OK);
        EXPECT_EQ(s.get_response_header("X-LiteSpeed-Cache-Control"), "no-cache");
        EXPECT_EQ(send_hdr_cb(&p), LSI_OK);
        EXPECT_EQ(s.get_response_header("X-LiteSpeed-Cache-Control"), "no-cache");
    }

    /* 3. CacheEnable public,esi=on sets pre-lookup modcache=0 even without EsiEnable On */
    {
        MockSession s;
        htaccess_directive_t *dirs = parse_str("CacheEnable public,esi=on\n");
        ASSERT_NE(dirs, nullptr);
        mod_htaccess_test_prime(s.handle(), dirs);
        EXPECT_EQ(s.get_env_var("modcache"), "0");
        lsi_param_t p = {};
        p.session = s.handle();
        EXPECT_EQ(rcvd_hdr_cb(&p), LSI_OK);
        EXPECT_EQ(s.get_response_header("X-LiteSpeed-Cache-Control"), "no-cache");
    }

    /* 4. Conditional <Files> X-LiteSpeed-Cache-Control opt-out runs before createEntry */
    {
        const char *ht = "CacheEnable public\n"
                         "<Files \"secret.php\">\n"
                         "    Header set X-LiteSpeed-Cache-Control \"no-cache\"\n"
                         "</Files>\n";
        MockSession secret;
        secret.set_request_uri("/app/secret.php");
        mod_htaccess_test_prime(secret.handle(), parse_str(ht));
        lsi_param_t ps = {};
        ps.session = secret.handle();
        EXPECT_EQ(rcvd_hdr_cb(&ps), LSI_OK);
        EXPECT_EQ(secret.get_response_header("X-LiteSpeed-Cache-Control"), "no-cache");

        MockSession pub;
        pub.set_request_uri("/app/index.php");
        mod_htaccess_test_prime(pub.handle(), parse_str(ht));
        lsi_param_t pp = {};
        pp.session = pub.handle();
        EXPECT_EQ(rcvd_hdr_cb(&pp), LSI_OK);
        EXPECT_EQ(pub.get_response_header("X-LiteSpeed-Cache-Control"), "public,max-age=3600");
    }

    /* 5. Conditional <If> Cache-Control: private, no-store opt-out explicitly vetoes
     * mod_cache::createEntry via X-LiteSpeed-Cache-Control: no-cache + modcache=0,
     * and <FilesMatch> Header append Cache-Control does not duplicate across RCVD + SEND hooks */
    {
        const char *ht = "CacheEnable public\n"
                         "<If \"true\">\n"
                         "    Header set Cache-Control \"private, no-store\"\n"
                         "</If>\n";
        MockSession s;
        s.set_request_uri("/checkout.php");
        mod_htaccess_test_prime(s.handle(), parse_str(ht));
        lsi_param_t p = {};
        p.session = s.handle();
        EXPECT_EQ(rcvd_hdr_cb(&p), LSI_OK);
        EXPECT_EQ(s.get_response_header("X-LiteSpeed-Cache-Control"), "no-cache");
        EXPECT_EQ(s.get_env_var("modcache"), "0");
    }
    {
        const char *ht = "<FilesMatch \"\\.php$\">\n"
                         "    Header append Cache-Control \"no-store\"\n"
                         "</FilesMatch>\n";
        MockSession s;
        s.set_request_uri("/account.php");
        s.add_response_header("Cache-Control", "max-age=60");
        mod_htaccess_test_prime(s.handle(), parse_str(ht));
        lsi_param_t p = {};
        p.session = s.handle();
        EXPECT_EQ(rcvd_hdr_cb(&p), LSI_OK);
        EXPECT_EQ(send_hdr_cb(&p), LSI_OK);
        EXPECT_EQ(s.get_response_header("Cache-Control"), "max-age=60, no-store");
    }

    /* 5b. RewriteRule [E=Cache-Control:no-cache] + CacheEnable public vetoes lookup
     * at URI_MAP_EARLY WITHOUT mutating RequestHeader/URI/QS before ModSecurity, and
     * retains no-cache across RCVD_RESP_HEADER; stock rewrite expands %{ENV:...}. */
    {
        std::string dir = make_temp_dir("p2_early_waf");
        ASSERT_FALSE(dir.empty());
        std::string ht = dir + "/.htaccess";
        ASSERT_TRUE(
            write_text_file(ht,
                            "CacheEnable public\n"
                            "RequestHeader set X-Mutated \"after-modsec\"\n"
                            "RewriteEngine On\n"
                            "RewriteRule ^orig$ /rewritten?newq=1 [E=Cache-Control:no-cache]\n",
                            0644));

        htaccess_cache_destroy();
        htaccess_cache_init(64);

        lsi_callback_pf early_cb = nullptr;
        lsi_callback_pf main_cb = nullptr;
        for (const lsi_serverhook_t *h = litehttpd_htaccess.serverhook; h && h->cb; ++h) {
            if (h->index == LSI_HKPT_URI_MAP && h->priority < LSI_HOOK_FIRST)
                early_cb = h->cb;
            else if (h->index == LSI_HKPT_URI_MAP && h->priority > LSI_HOOK_NORMAL)
                main_cb = h->cb;
        }
        ASSERT_NE(early_cb, nullptr);
        ASSERT_NE(main_cb, nullptr);

        MockSession s;
        s.set_doc_root(dir);
        s.set_request_uri("/orig");
        s.set_query_string("attack=1");
        s.add_request_header("X-Orig", "keep");
        lsi_param_t p = {};
        p.session = s.handle();

        /* After early pass (-12), modcache=0 is set while RequestHeader, URI, and QS
         * remain completely untouched for ModSecurity (+10). */
        EXPECT_EQ(early_cb(&p), LSI_OK);
        EXPECT_EQ(s.get_env_var("modcache"), "0");
        EXPECT_FALSE(s.has_request_header("X-Mutated"));
        EXPECT_EQ(s.get_request_uri(), "/orig");
        EXPECT_EQ(s.get_query_string(), "attack=1");

        /* After main URI_MAP (+100), RequestHeader & rewrite run cleanly, and
         * RCVD_RESP_HEADER refuses to overwrite rewrite veto with public,max-age=3600. */
        EXPECT_EQ(main_cb(&p), LSI_OK);
        EXPECT_EQ(s.get_request_header("X-Mutated"), "after-modsec");
        EXPECT_EQ(rcvd_hdr_cb(&p), LSI_OK);
        EXPECT_EQ(s.get_response_header("X-LiteSpeed-Cache-Control"), "no-cache");

        unlink(ht.c_str());
        rmdir(dir.c_str());
    }
    {
        MockSession s;
        s.set_request_uri("/product");
        s.add_env_var("LSCACHE_VARY_VALUE", "vip_tier");
        const char *ht =
            "RewriteEngine On\n"
            "RewriteRule .* - [E=Cache-Control:vary=%{ENV:LSCACHE_VARY_VALUE}+ismobile]\n";
        htaccess_directive_t *dirs = parse_str(ht);
        ASSERT_NE(dirs, nullptr);
        EXPECT_EQ(rewrite_native_exec(s.handle(), dirs, "/"), 0);
        EXPECT_EQ(s.get_env_var("cache-control"), "vary=vip_tier+ismobile");
        htaccess_directives_free(dirs);
    }

    /* 5c. Deep container nesting (> 8 up to depth 32) honors CacheLookup off + opt-out Header */
    {
        std::string ht = "CacheEnable public\n";
        for (int i = 0; i < 10; i++)
            ht += "<If \"true\">\n";
        ht += "CacheLookup off\nHeader set X-LiteSpeed-Cache-Control \"no-cache\"\n";
        for (int i = 0; i < 10; i++)
            ht += "</If>\n";
        MockSession s;
        s.set_request_uri("/deep.php");
        mod_htaccess_test_prime(s.handle(), parse_str(ht.c_str()));
        EXPECT_EQ(s.get_env_var("modcache"), "0");
        lsi_param_t p = {};
        p.session = s.handle();
        EXPECT_EQ(rcvd_hdr_cb(&p), LSI_OK);
        EXPECT_EQ(s.get_response_header("X-LiteSpeed-Cache-Control"), "no-cache");
    }

    /* 6. AllowOverrideList CacheLookup / CacheEngine respect exact spelling */
    {
        std::string dir = make_temp_dir("p2_aol_cache");
        ASSERT_FALSE(dir.empty());
        std::string ht = dir + "/.htaccess";
        ASSERT_TRUE(write_text_file(ht, "CacheLookup off\nCacheEngine off\nLiteMage off\n", 0644));

        htaccess_cache_destroy();
        htaccess_cache_init(64);

        MockSession s_lk;
        s_lk.add_env_var("HTACCESS_ALLOW_OVERRIDE", "None");
        s_lk.add_env_var("HTACCESS_ALLOW_OVERRIDE_LIST", "CacheLookup");
        int err = 0;
        htaccess_directive_t *d_lk =
            htaccess_dirwalk_ex(s_lk.handle(), dir.c_str(), dir.c_str(), &err);
        EXPECT_EQ(err, 0);
        ASSERT_NE(d_lk, nullptr);
        EXPECT_EQ(d_lk->type, DIR_CACHE_LOOKUP);
        EXPECT_STREQ(d_lk->directive_name, "CacheLookup");
        EXPECT_EQ(d_lk->next, nullptr);
        htaccess_directives_free(d_lk);

        htaccess_cache_destroy();
        htaccess_cache_init(64);
        MockSession s_ce;
        s_ce.add_env_var("HTACCESS_ALLOW_OVERRIDE", "None");
        s_ce.add_env_var("HTACCESS_ALLOW_OVERRIDE_LIST", "CacheEngine");
        htaccess_directive_t *d_ce =
            htaccess_dirwalk_ex(s_ce.handle(), dir.c_str(), dir.c_str(), &err);
        EXPECT_EQ(err, 0);
        ASSERT_NE(d_ce, nullptr);
        EXPECT_EQ(d_ce->type, DIR_CACHE_LOOKUP);
        EXPECT_STREQ(d_ce->directive_name, "CacheEngine");
        EXPECT_EQ(d_ce->next, nullptr);
        htaccess_directives_free(d_ce);

        unlink(ht.c_str());
        rmdir(dir.c_str());
    }

    mod_htaccess_cleanup(&litehttpd_htaccess);
}

TEST(Phase2Security, ThirdPassCodexCacheEsiRewriteInvariants)
{
    struct ScopedTtlOff {
        ScopedTtlOff()
        {
            setenv("HTACCESS_STAT_CACHE_TTL_MS", "0", 1);
        }
        ~ScopedTtlOff()
        {
            unsetenv("HTACCESS_STAT_CACHE_TTL_MS");
        }
    } ttl_off;
    mock_lsiapi::reset_global_state();
    ASSERT_EQ(litehttpd_htaccess.init_pf(&litehttpd_htaccess), LSI_OK);

    lsi_callback_pf uri_early_cb = nullptr;
    lsi_callback_pf uri_main_cb = nullptr;
    lsi_callback_pf rcvd_hdr_cb = nullptr;
    lsi_callback_pf send_hdr_cb = nullptr;
    for (const lsi_serverhook_t *h = litehttpd_htaccess.serverhook; h && h->cb; ++h) {
        if (h->index == LSI_HKPT_URI_MAP && h->priority < LSI_HOOK_FIRST)
            uri_early_cb = h->cb;
        else if (h->index == LSI_HKPT_URI_MAP && h->priority > LSI_HOOK_NORMAL)
            uri_main_cb = h->cb;
        else if (h->index == LSI_HKPT_RCVD_RESP_HEADER)
            rcvd_hdr_cb = h->cb;
        else if (h->index == LSI_HKPT_SEND_RESP_HEADER)
            send_hdr_cb = h->cb;
    }
    ASSERT_NE(uri_early_cb, nullptr);
    ASSERT_NE(uri_main_cb, nullptr);
    ASSERT_NE(rcvd_hdr_cb, nullptr);
    ASSERT_NE(send_hdr_cb, nullptr);

    /* 1. Rewrite cache-key envs applied BEFORE mod_cache (-10) and NOT duplicated at +100 */
    {
        std::string dir = make_temp_dir("p2_early_ckey");
        ASSERT_FALSE(dir.empty());
        std::string ht = dir + "/.htaccess";
        ASSERT_TRUE(
            write_text_file(ht,
                            "RewriteEngine On\n"
                            "RewriteRule .* - [E=Cache-Vary:my_cookie]\n"
                            "RewriteRule .* - [E=Cache-Key-Mod:-qs:utm_source]\n"
                            "RewriteRule .* - [E=Cache-Control:vary=%{ENV:LSCACHE_VARY_VALUE}]\n",
                            0644));

        MockSession s;
        s.set_doc_root(dir);
        s.set_request_uri("/shop");
        s.add_env_var("LSCACHE_VARY_VALUE", "tier1");
        lsi_param_t p = {};
        p.session = s.handle();

        EXPECT_EQ(uri_early_cb(&p), LSI_OK);
        EXPECT_EQ(s.get_env_var("cache-vary"), "my_cookie");
        EXPECT_EQ(s.get_env_var("cache-key-mod"), "-qs:utm_source");
        EXPECT_EQ(s.get_env_var("cache-control"), "vary=tier1");
        EXPECT_FALSE(s.has_env_var("modcache"));

        /* Sentinel checks that on_uri_map (+100) consumes early slot rather than re-invoking
         * set_env (which in real OLS checkVaryEnv/checkCtrlEnv would append duplicates). */
        s.add_env_var("cache-vary", "early_consumed_sentinel");
        EXPECT_EQ(uri_main_cb(&p), LSI_OK);
        EXPECT_EQ(s.get_env_var("cache-vary"), "early_consumed_sentinel");
        EXPECT_FALSE(s.has_env_var("modcache"));

        /* If an env var mutates after early lookup, main URI_MAP must veto cache store. */
        MockSession s_mut;
        s_mut.set_doc_root(dir);
        s_mut.set_request_uri("/shop");
        s_mut.add_env_var("LSCACHE_VARY_VALUE", "tier1");
        lsi_param_t pm = {};
        pm.session = s_mut.handle();
        EXPECT_EQ(uri_early_cb(&pm), LSI_OK);
        EXPECT_EQ(s_mut.get_env_var("cache-control"), "vary=tier1");
        s_mut.add_env_var("LSCACHE_VARY_VALUE", "tier2");
        EXPECT_EQ(uri_main_cb(&pm), LSI_OK);
        EXPECT_EQ(s_mut.get_env_var("modcache"), "0");
        EXPECT_EQ(s_mut.get_env_var("cache-control"), "no-cache");

        unlink(ht.c_str());
        rmdir(dir.c_str());
    }

    /* 2. Upstream Cache-Control: private / no-store veto survives Header set/unset Cache-Control */
    {
        std::string dir = make_temp_dir("p2_up_cc_veto");
        ASSERT_FALSE(dir.empty());
        std::string ht = dir + "/.htaccess";
        ASSERT_TRUE(write_text_file(
            ht, "CacheEnable public\nHeader set Cache-Control \"public, max-age=600\"\n", 0644));

        MockSession s_priv;
        s_priv.set_doc_root(dir);
        s_priv.set_request_uri("/account");
        lsi_session_set_status(s_priv.handle(), 200);
        s_priv.add_response_header("Cache-Control", "private");
        lsi_param_t pp = {};
        pp.session = s_priv.handle();
        EXPECT_EQ(uri_early_cb(&pp), LSI_OK);
        EXPECT_EQ(uri_main_cb(&pp), LSI_OK);
        EXPECT_EQ(rcvd_hdr_cb(&pp), LSI_OK);
        EXPECT_EQ(s_priv.get_env_var("modcache"), "0");
        EXPECT_EQ(s_priv.get_response_header("X-LiteSpeed-Cache-Control"), "no-cache");
        EXPECT_EQ(send_hdr_cb(&pp), LSI_OK);
        EXPECT_EQ(s_priv.get_response_header("X-LiteSpeed-Cache-Control"), "no-cache");

        MockSession s_ns;
        s_ns.set_doc_root(dir);
        s_ns.set_request_uri("/checkout");
        lsi_session_set_status(s_ns.handle(), 200);
        s_ns.add_response_header("Cache-Control", "no-store");
        lsi_param_t pns = {};
        pns.session = s_ns.handle();
        EXPECT_EQ(uri_early_cb(&pns), LSI_OK);
        EXPECT_EQ(uri_main_cb(&pns), LSI_OK);
        EXPECT_EQ(rcvd_hdr_cb(&pns), LSI_OK);
        EXPECT_EQ(s_ns.get_env_var("modcache"), "0");
        EXPECT_EQ(s_ns.get_response_header("X-LiteSpeed-Cache-Control"), "no-cache");

        unlink(ht.c_str());
        rmdir(dir.c_str());
    }

    /* 3. Simulated state in RewriteCond: prior rule [E=...] and internal rewrite URI/QS */
    {
        std::string dir = make_temp_dir("p2_sim_cond");
        ASSERT_FALSE(dir.empty());
        std::string ht = dir + "/.htaccess";
        ASSERT_TRUE(write_text_file(ht,
                                    "RewriteEngine On\n"
                                    "RewriteRule ^entry$ /target?secret=1 [E=IS_DYN:yes]\n"
                                    "RewriteCond %{ENV:IS_DYN} =yes\n"
                                    "RewriteCond %{REQUEST_URI} ^/target$\n"
                                    "RewriteCond %{QUERY_STRING} secret=1\n"
                                    "RewriteRule .* - [E=Cache-Control:no-cache]\n",
                                    0644));

        MockSession s;
        s.set_doc_root(dir);
        s.set_request_uri("/entry");
        lsi_param_t p = {};
        p.session = s.handle();
        EXPECT_EQ(uri_early_cb(&p), LSI_OK);
        EXPECT_EQ(s.get_env_var("modcache"), "0");

        unlink(ht.c_str());
        rmdir(dir.c_str());
    }

    /* 4. On a MISS, Header append Cache-Control runs once; on a local LSCache HIT,
     * mod_cache storage headers (X-LiteSpeed-Cache-Control) are skipped while client-facing
     * request-conditional Cache-Control still runs */
    {
        std::string dir = make_temp_dir("p2_cache_hit_hdr");
        ASSERT_FALSE(dir.empty());
        std::string ht = dir + "/.htaccess";
        ASSERT_TRUE(write_text_file(ht,
                                    "CacheEnable public\n"
                                    "Header append Cache-Control \"max-age=60\"\n"
                                    "Header set X-LiteSpeed-Cache-Control \"public,max-age=999\"\n",
                                    0644));

        MockSession s_miss;
        s_miss.set_doc_root(dir);
        s_miss.set_request_uri("/miss");
        s_miss.set_req_handler_type("lsapi");
        lsi_session_set_status(s_miss.handle(), 200);
        s_miss.add_response_header("Cache-Control", "public");
        lsi_param_t ph = {};
        ph.session = s_miss.handle();
        EXPECT_EQ(uri_early_cb(&ph), LSI_OK);
        EXPECT_EQ(uri_main_cb(&ph), LSI_OK);
        EXPECT_EQ(rcvd_hdr_cb(&ph), LSI_OK);
        EXPECT_EQ(send_hdr_cb(&ph), LSI_OK);
        EXPECT_EQ(s_miss.get_response_header("Cache-Control"), "public, max-age=60");

        ASSERT_TRUE(write_text_file(ht,
                                    "CacheEnable public\n"
                                    "Header set X-LiteSpeed-Cache-Control \"public,max-age=999\"\n"
                                    "<If \"%{HTTP_USER_AGENT} =~ /Mobile/\">\n"
                                    "    Header set Cache-Control \"private, no-store\"\n"
                                    "</If>\n",
                                    0644));

        MockSession s_hit;
        s_hit.set_doc_root(dir);
        s_hit.set_request_uri("/cached");
        s_hit.set_req_handler_type("module");
        s_hit.add_request_header("User-Agent", "MobileSafari/1.0");
        lsi_session_set_status(s_hit.handle(), 200);
        s_hit.add_response_header("X-LiteSpeed-Cache", "hit");
        s_hit.add_response_header("X-LiteSpeed-Cache-Control", "public,max-age=60");
        s_hit.add_response_header("Cache-Control", "public, max-age=60");
        ph.session = s_hit.handle();
        EXPECT_EQ(uri_early_cb(&ph), LSI_OK);
        EXPECT_EQ(uri_main_cb(&ph), LSI_OK);
        EXPECT_EQ(rcvd_hdr_cb(&ph), LSI_OK);
        EXPECT_EQ(send_hdr_cb(&ph), LSI_OK);
        EXPECT_EQ(s_hit.get_response_header("X-LiteSpeed-Cache-Control"), "public,max-age=60");
        EXPECT_EQ(s_hit.get_response_header("Cache-Control"), "private, no-store");

        unlink(ht.c_str());
        rmdir(dir.c_str());
    }

    /* 5. Fast pre-scan returns 0 immediately when no RewriteRule mentions cache-* env */
    {
        MockSession s;
        s.set_request_uri("/post-title/");
        htaccess_directive_t *dirs = parse_str("RewriteEngine On\n"
                                               "RewriteCond %{REQUEST_FILENAME} !-f\n"
                                               "RewriteRule . /index.php [L]\n");
        ASSERT_NE(dirs, nullptr);
        EXPECT_EQ(rewrite_native_inspect_cache_optout(s.handle(), dirs, "/"), 0);
        htaccess_directives_free(dirs);
    }

    mod_htaccess_cleanup(&litehttpd_htaccess);
}

TEST(Phase2Security, FourthPassCodexCachePrivacyRewriteAndHeaderInvariants)
{
    struct ScopedTtlOff {
        ScopedTtlOff()
        {
            setenv("HTACCESS_STAT_CACHE_TTL_MS", "0", 1);
        }
        ~ScopedTtlOff()
        {
            unsetenv("HTACCESS_STAT_CACHE_TTL_MS");
        }
    } ttl_off;
    mock_lsiapi::reset_global_state();
    ASSERT_EQ(litehttpd_htaccess.init_pf(&litehttpd_htaccess), LSI_OK);

    lsi_callback_pf uri_early_cb = nullptr;
    lsi_callback_pf uri_main_cb = nullptr;
    lsi_callback_pf rcvd_hdr_cb = nullptr;
    lsi_callback_pf send_hdr_cb = nullptr;
    for (const lsi_serverhook_t *h = litehttpd_htaccess.serverhook; h && h->cb; ++h) {
        if (h->index == LSI_HKPT_URI_MAP && h->priority < LSI_HOOK_FIRST)
            uri_early_cb = h->cb;
        else if (h->index == LSI_HKPT_URI_MAP && h->priority > LSI_HOOK_NORMAL)
            uri_main_cb = h->cb;
        else if (h->index == LSI_HKPT_RCVD_RESP_HEADER)
            rcvd_hdr_cb = h->cb;
        else if (h->index == LSI_HKPT_SEND_RESP_HEADER)
            send_hdr_cb = h->cb;
    }
    ASSERT_NE(uri_early_cb, nullptr);
    ASSERT_NE(uri_main_cb, nullptr);
    ASSERT_NE(rcvd_hdr_cb, nullptr);
    ASSERT_NE(send_hdr_cb, nullptr);

    /* #1 Ambiguous early cache: SetEnvIf/RequestHeader interacting with cache/rewrite forces
     * early lookup bypass (modcache=0) */
    {
        std::string dir = make_temp_dir("p2_ambig_early");
        ASSERT_FALSE(dir.empty());
        std::string ht = dir + "/.htaccess";
        ASSERT_TRUE(write_text_file(ht,
                                    "CacheEnable public\n"
                                    "RequestHeader set X-Mobile \"1\"\n"
                                    "RewriteEngine On\n"
                                    "RewriteCond %{HTTP:X-Mobile} ^1$\n"
                                    "RewriteRule .* - [E=Cache-Control:vary=mobile]\n",
                                    0644));

        MockSession s;
        s.set_doc_root(dir);
        s.set_request_uri("/page");
        lsi_param_t ph = {};
        ph.session = s.handle();
        EXPECT_EQ(uri_early_cb(&ph), LSI_OK);
        EXPECT_EQ(s.get_env_var("modcache"), "0");

        unlink(ht.c_str());
        rmdir(dir.c_str());
    }

    /* #2 & #5 Proxy X-LiteSpeed-Cache: hit + no-store STILL vetoed (proxy != local mod_cache),
     * while Header always unset X-LiteSpeed-Cache runs at send time on both MISS and local HIT */
    {
        std::string dir = make_temp_dir("p2_proxy_hit_hdr");
        ASSERT_FALSE(dir.empty());
        std::string ht = dir + "/.htaccess";
        ASSERT_TRUE(write_text_file(ht,
                                    "CacheEnable public\n"
                                    "Header append Cache-Control \"max-age=60\"\n"
                                    "Header always unset X-LiteSpeed-Cache\n",
                                    0644));

        MockSession s_proxy;
        s_proxy.set_doc_root(dir);
        s_proxy.set_request_uri("/proxied");
        s_proxy.set_req_handler_type("proxy");
        lsi_session_set_status(s_proxy.handle(), 200);
        s_proxy.add_response_header("X-LiteSpeed-Cache", "hit");
        s_proxy.add_response_header("Cache-Control", "no-store");
        lsi_param_t ph = {};
        ph.session = s_proxy.handle();
        EXPECT_EQ(uri_early_cb(&ph), LSI_OK);
        EXPECT_EQ(uri_main_cb(&ph), LSI_OK);
        EXPECT_EQ(rcvd_hdr_cb(&ph), LSI_OK);
        EXPECT_EQ(send_hdr_cb(&ph), LSI_OK);
        EXPECT_EQ(s_proxy.get_response_header("Cache-Control"), "no-store, max-age=60");
        EXPECT_EQ(s_proxy.get_response_header("X-LiteSpeed-Cache-Control"), "no-cache");
        EXPECT_EQ(s_proxy.get_env_var("modcache"), "0");
        EXPECT_EQ(s_proxy.get_response_header("X-LiteSpeed-Cache"), "");

        ASSERT_TRUE(write_text_file(ht,
                                    "CacheEnable public\n"
                                    "SetEnvIf User-Agent \"PrivClient\" IS_PRIV=1\n"
                                    "Header set Cache-Control \"private\" env=IS_PRIV\n"
                                    "Header set X-LiteSpeed-Cache-Control \"public,max-age=999\"\n"
                                    "Header always unset X-LiteSpeed-Cache\n",
                                    0644));

        MockSession s_local_hit;
        s_local_hit.set_doc_root(dir);
        s_local_hit.set_request_uri("/cached");
        s_local_hit.set_req_handler_type("module");
        s_local_hit.add_request_header("User-Agent", "PrivClient/1.0");
        lsi_session_set_status(s_local_hit.handle(), 200);
        s_local_hit.add_response_header("X-LiteSpeed-Cache", "hit");
        s_local_hit.add_response_header("X-LiteSpeed-Cache-Control", "public,max-age=60");
        s_local_hit.add_response_header("Cache-Control", "public, max-age=60");
        ph.session = s_local_hit.handle();
        EXPECT_EQ(uri_early_cb(&ph), LSI_OK);
        EXPECT_EQ(uri_main_cb(&ph), LSI_OK);
        EXPECT_EQ(rcvd_hdr_cb(&ph), LSI_OK);
        EXPECT_EQ(send_hdr_cb(&ph), LSI_OK);
        EXPECT_EQ(s_local_hit.get_response_header("X-LiteSpeed-Cache-Control"),
                  "public,max-age=60");
        EXPECT_EQ(s_local_hit.get_response_header("Cache-Control"), "private");
        EXPECT_EQ(s_local_hit.get_response_header("X-LiteSpeed-Cache"), "");

        unlink(ht.c_str());
        rmdir(dir.c_str());
    }

    /* #3 Upstream Cache-Control: private lock cannot be widened to public/shared, even under
     * CacheEnable private + Header override (including send-only path when rcvd hook skipped) */
    {
        std::string dir = make_temp_dir("p2_priv_lock");
        ASSERT_FALSE(dir.empty());
        std::string ht_widen = dir + "/.htaccess";
        ASSERT_TRUE(
            write_text_file(ht_widen,
                            "CacheEnable private\n"
                            "Header always set X-LiteSpeed-Cache-Control \"public,max-age=60\"\n",
                            0644));

        MockSession s_widen;
        s_widen.set_doc_root(dir);
        s_widen.set_request_uri("/account");
        s_widen.set_req_handler_type("lsapi");
        lsi_session_set_status(s_widen.handle(), 200);
        s_widen.add_response_header("Cache-Control", "private, max-age=120");
        lsi_param_t ph = {};
        ph.session = s_widen.handle();
        EXPECT_EQ(uri_early_cb(&ph), LSI_OK);
        EXPECT_EQ(uri_main_cb(&ph), LSI_OK);
        EXPECT_EQ(rcvd_hdr_cb(&ph), LSI_OK);
        EXPECT_EQ(send_hdr_cb(&ph), LSI_OK);
        EXPECT_EQ(s_widen.get_response_header("X-LiteSpeed-Cache-Control"), "no-cache");
        EXPECT_EQ(s_widen.get_env_var("modcache"), "0");

        /* Send-only fallback without rcvd_hdr_cb: initial Cache-Control: private still locks */
        ASSERT_TRUE(write_text_file(ht_widen,
                                    "CacheEnable public\n"
                                    "Header set Cache-Control \"public, max-age=60\"\n",
                                    0644));
        MockSession s_send_only;
        s_send_only.set_doc_root(dir);
        s_send_only.set_request_uri("/account-send");
        lsi_session_set_status(s_send_only.handle(), 200);
        s_send_only.add_response_header("Cache-Control", "private");
        ph.session = s_send_only.handle();
        EXPECT_EQ(uri_early_cb(&ph), LSI_OK);
        EXPECT_EQ(uri_main_cb(&ph), LSI_OK);
        EXPECT_EQ(send_hdr_cb(&ph), LSI_OK);
        EXPECT_EQ(s_send_only.get_response_header("X-LiteSpeed-Cache-Control"), "no-cache");
        EXPECT_EQ(s_send_only.get_response_header("Cache-Control"), "public, max-age=60");

        /* Legitimate CacheEnable private without public widening preserves private,max-age=... */
        ASSERT_TRUE(write_text_file(ht_widen, "CacheEnable private\n", 0644));
        MockSession s_ok;
        s_ok.set_doc_root(dir);
        s_ok.set_request_uri("/account-ok");
        s_ok.set_req_handler_type("lsapi");
        lsi_session_set_status(s_ok.handle(), 200);
        s_ok.add_response_header("Cache-Control", "private, max-age=120");
        ph.session = s_ok.handle();
        EXPECT_EQ(uri_early_cb(&ph), LSI_OK);
        EXPECT_EQ(uri_main_cb(&ph), LSI_OK);
        EXPECT_EQ(rcvd_hdr_cb(&ph), LSI_OK);
        EXPECT_EQ(send_hdr_cb(&ph), LSI_OK);
        EXPECT_NE(s_ok.get_response_header("X-LiteSpeed-Cache-Control").find("private"),
                  std::string::npos);

        unlink(ht_widen.c_str());
        rmdir(dir.c_str());
    }

    /* #4, #6, #7, #8: no-autoflush on POST, cache-ctrl alias, literal apostrophe in unquoted E=,
     * and patched-engine detection */
    {
        std::string dir = make_temp_dir("p2_rw_early_flags");
        ASSERT_FALSE(dir.empty());
        std::string ht = dir + "/.htaccess";
        ASSERT_TRUE(write_text_file(ht,
                                    "RewriteEngine On\n"
                                    "RewriteRule ^post$ - [E=Cache-Control:no-autoflush]\n"
                                    "RewriteRule ^alias$ - [E=cache-ctrl:vary=t1]\n",
                                    0644));

        MockSession s_post;
        s_post.set_doc_root(dir);
        s_post.set_method("POST");
        s_post.set_request_uri("/post");
        lsi_param_t ph = {};
        ph.session = s_post.handle();
        EXPECT_EQ(uri_early_cb(&ph), LSI_OK);
        EXPECT_EQ(s_post.get_env_var("cache-control"), "no-autoflush");

        MockSession s_alias;
        s_alias.set_doc_root(dir);
        s_alias.set_request_uri("/alias");
        ph.session = s_alias.handle();
        EXPECT_EQ(uri_early_cb(&ph), LSI_OK);
        EXPECT_EQ(s_alias.get_env_var("cache-control"), "vary=t1");

        /* Literal apostrophe in unquoted E= value parses & executes cleanly */
        MockSession s_apos;
        s_apos.set_request_uri("/item");
        htaccess_directive_t *dirs_apos =
            parse_str("RewriteEngine On\n"
                      "RewriteRule ^item$ - [E=LABEL:it's-ready,L]\n");
        ASSERT_NE(dirs_apos, nullptr);
        EXPECT_EQ(htaccess_rw_directives_need_patched_engine(dirs_apos), 0);
        EXPECT_EQ(rewrite_native_exec(s_apos.handle(), dirs_apos, "/"), 0);
        EXPECT_EQ(s_apos.get_env_var("LABEL"), "it's-ready");
        htaccess_directives_free(dirs_apos);

        /* [N] / %{LA-U:...} require patched engine; plain vary does not */
        htaccess_directive_t *dirs_la = parse_str("RewriteEngine On\n"
                                                  "RewriteCond %{LA-U:REQUEST_FILENAME} !-f\n"
                                                  "RewriteRule .* - [E=Cache-Control:vary=v1,L]\n");
        ASSERT_NE(dirs_la, nullptr);
        EXPECT_EQ(htaccess_dirs_have_cache_rewrite_rules(dirs_la), 1);
        EXPECT_EQ(htaccess_rw_directives_need_patched_engine(dirs_la), 1);
        htaccess_directives_free(dirs_la);

        unlink(ht.c_str());
        rmdir(dir.c_str());
    }

    mod_htaccess_cleanup(&litehttpd_htaccess);
}

TEST(Phase2Security, FifthPassCodexCacheOptoutIfDepAndRewriteFlags)
{
    struct ScopedTtlOff {
        ScopedTtlOff()
        {
            setenv("HTACCESS_STAT_CACHE_TTL_MS", "0", 1);
        }
        ~ScopedTtlOff()
        {
            unsetenv("HTACCESS_STAT_CACHE_TTL_MS");
        }
    } ttl_off;
    mock_lsiapi::reset_global_state();
    ASSERT_EQ(litehttpd_htaccess.init_pf(&litehttpd_htaccess), LSI_OK);

    lsi_callback_pf uri_early_cb = nullptr;
    lsi_callback_pf uri_main_cb = nullptr;
    lsi_callback_pf rcvd_hdr_cb = nullptr;
    lsi_callback_pf send_hdr_cb = nullptr;
    for (const lsi_serverhook_t *h = litehttpd_htaccess.serverhook; h && h->cb; ++h) {
        if (h->index == LSI_HKPT_URI_MAP && h->priority < LSI_HOOK_FIRST)
            uri_early_cb = h->cb;
        else if (h->index == LSI_HKPT_URI_MAP && h->priority > LSI_HOOK_NORMAL)
            uri_main_cb = h->cb;
        else if (h->index == LSI_HKPT_RCVD_RESP_HEADER)
            rcvd_hdr_cb = h->cb;
        else if (h->index == LSI_HKPT_SEND_RESP_HEADER)
            send_hdr_cb = h->cb;
    }
    ASSERT_NE(uri_early_cb, nullptr);
    ASSERT_NE(uri_main_cb, nullptr);
    ASSERT_NE(rcvd_hdr_cb, nullptr);
    ASSERT_NE(send_hdr_cb, nullptr);

    /* #1 Upstream X-LiteSpeed-Cache-Control: no-cache/no-store cannot be overridden to public */
    {
        std::string dir = make_temp_dir("p2_up_xcc_optout");
        ASSERT_FALSE(dir.empty());
        std::string ht = dir + "/.htaccess";
        ASSERT_TRUE(
            write_text_file(ht,
                            "CacheEnable public\n"
                            "Header always set X-LiteSpeed-Cache-Control \"public,max-age=60\"\n",
                            0644));

        MockSession s_rcvd;
        s_rcvd.set_doc_root(dir);
        s_rcvd.set_request_uri("/app-optout");
        s_rcvd.set_req_handler_type("lsapi");
        lsi_session_set_status(s_rcvd.handle(), 200);
        s_rcvd.add_response_header("X-LiteSpeed-Cache-Control", "no-store");
        lsi_param_t ph = {};
        ph.session = s_rcvd.handle();
        EXPECT_EQ(uri_early_cb(&ph), LSI_OK);
        EXPECT_EQ(uri_main_cb(&ph), LSI_OK);
        EXPECT_EQ(rcvd_hdr_cb(&ph), LSI_OK);
        EXPECT_EQ(send_hdr_cb(&ph), LSI_OK);
        EXPECT_EQ(s_rcvd.get_response_header("X-LiteSpeed-Cache-Control"), "no-cache");
        EXPECT_EQ(s_rcvd.get_env_var("modcache"), "0");

        /* Same guarantee on send-only path when rcvd_hdr_cb did not run */
        MockSession s_send;
        s_send.set_doc_root(dir);
        s_send.set_request_uri("/app-optout-send");
        lsi_session_set_status(s_send.handle(), 200);
        s_send.add_response_header("X-LiteSpeed-Cache-Control", "no-cache");
        ph.session = s_send.handle();
        EXPECT_EQ(uri_early_cb(&ph), LSI_OK);
        EXPECT_EQ(uri_main_cb(&ph), LSI_OK);
        EXPECT_EQ(send_hdr_cb(&ph), LSI_OK);
        EXPECT_EQ(s_send.get_response_header("X-LiteSpeed-Cache-Control"), "no-cache");

        unlink(ht.c_str());
        rmdir(dir.c_str());
    }

    /* #2 Conditional <If> cache vetoes depending on SetEnvIf/RequestHeader/RewriteRule [E=]
     * force early modcache=0, while static non-mutated <If> on GET does not */
    {
        std::string dir = make_temp_dir("p2_if_cache_dep");
        ASSERT_FALSE(dir.empty());
        std::string ht = dir + "/.htaccess";

        ASSERT_TRUE(write_text_file(ht,
                                    "CacheEnable public\n"
                                    "SetEnvIf User-Agent \"Admin\" IS_ADMIN=1\n"
                                    "<If \"%{ENV:IS_ADMIN} == '1'\">\n"
                                    "    CacheLookup off\n"
                                    "</If>\n",
                                    0644));
        MockSession s_envif;
        s_envif.set_doc_root(dir);
        s_envif.set_request_uri("/dash");
        s_envif.add_request_header("User-Agent", "AdminBrowser/1.0");
        lsi_param_t ph = {};
        ph.session = s_envif.handle();
        EXPECT_EQ(uri_early_cb(&ph), LSI_OK);
        EXPECT_EQ(s_envif.get_env_var("modcache"), "0");

        ASSERT_TRUE(write_text_file(ht,
                                    "CacheEnable public\n"
                                    "RequestHeader set X-Force-Esi \"1\"\n"
                                    "<If \"%{HTTP:X-Force-Esi} == '1'\">\n"
                                    "    EsiEnable On\n"
                                    "</If>\n",
                                    0644));
        MockSession s_rhdr;
        s_rhdr.set_doc_root(dir);
        s_rhdr.set_request_uri("/esi-hdr");
        ph.session = s_rhdr.handle();
        EXPECT_EQ(uri_early_cb(&ph), LSI_OK);
        EXPECT_EQ(s_rhdr.get_env_var("modcache"), "0");

        ASSERT_TRUE(write_text_file(ht,
                                    "CacheEnable public\n"
                                    "<If \"%{REQUEST_METHOD} == 'POST'\">\n"
                                    "    CacheLookup off\n"
                                    "</If>\n",
                                    0644));
        MockSession s_static_get;
        s_static_get.set_doc_root(dir);
        s_static_get.set_method("GET");
        s_static_get.set_request_uri("/ok");
        ph.session = s_static_get.handle();
        EXPECT_EQ(uri_early_cb(&ph), LSI_OK);
        EXPECT_EQ(s_static_get.get_env_var("modcache"), "");

        unlink(ht.c_str());
        rmdir(dir.c_str());
    }

    /* #4 Staged LSCACHE_VARY_VALUE between sequential rewrite rules */
    {
        std::string dir = make_temp_dir("p2_lscache_vary_chain");
        ASSERT_FALSE(dir.empty());
        std::string ht = dir + "/.htaccess";
        ASSERT_TRUE(write_text_file(
            ht,
            "CacheEnable public\n"
            "RewriteEngine On\n"
            "RewriteRule .* - [E=Cache-Control:vary=tier1]\n"
            "RewriteRule .* - [E=Cache-Control:vary=%{ENV:LSCACHE_VARY_VALUE}+ismobile]\n",
            0644));

        MockSession s;
        s.set_doc_root(dir);
        s.set_request_uri("/forum");
        s.set_req_handler_type("lsapi");
        lsi_session_set_status(s.handle(), 200);
        lsi_param_t ph = {};
        ph.session = s.handle();
        EXPECT_EQ(uri_early_cb(&ph), LSI_OK);
        EXPECT_EQ(s.get_env_var("modcache"), "");
        EXPECT_EQ(s.get_env_var("cache-control"), "vary=tier1+ismobile");

        EXPECT_EQ(uri_main_cb(&ph), LSI_OK);
        EXPECT_EQ(s.get_env_var("LSCACHE_VARY_VALUE"), "tier1+ismobile");
        EXPECT_EQ(s.get_env_var("cache-control"), "vary=tier1+ismobile");
        EXPECT_EQ(rcvd_hdr_cb(&ph), LSI_OK);
        EXPECT_NE(s.get_response_header("X-LiteSpeed-Cache-Control").find("public"),
                  std::string::npos);

        unlink(ht.c_str());
        rmdir(dir.c_str());
    }

    /* #5 PT / NE / END / E=!FOO require patched rewrite engine; L/NC/QSA/E= do not */
    {
        htaccess_directive_t *d_pt = parse_str("RewriteEngine On\nRewriteRule ^a$ /b [PT,L]\n");
        htaccess_directive_t *d_unset =
            parse_str("RewriteEngine On\nRewriteRule ^a$ - [E=!SECRET,L]\n");
        htaccess_directive_t *d_basic =
            parse_str("RewriteEngine On\nRewriteRule ^a$ /b [QSA,NC,L]\n");
        ASSERT_NE(d_pt, nullptr);
        ASSERT_NE(d_unset, nullptr);
        ASSERT_NE(d_basic, nullptr);
        EXPECT_EQ(htaccess_rw_directives_need_patched_engine(d_pt), 1);
        EXPECT_EQ(htaccess_rw_directives_need_patched_engine(d_unset), 1);
        EXPECT_EQ(htaccess_rw_directives_need_patched_engine(d_basic), 0);
        htaccess_directives_free(d_pt);
        htaccess_directives_free(d_unset);
        htaccess_directives_free(d_basic);
    }

    /* #7 Child AIPolicyVerify Off (or AIPolicy Off) re-enables caching cleanly */
    {
        std::string dir = make_temp_dir("p2_ai_verify_off");
        ASSERT_FALSE(dir.empty());
        std::string sub = dir + "/public-sub";
        ASSERT_EQ(mkdir(sub.c_str(), 0755), 0);
        std::string ht_parent = dir + "/.htaccess";
        std::string ht_child = sub + "/.htaccess";
        ASSERT_TRUE(write_text_file(ht_parent, "AIPolicyVerify spoof-deny\n", 0644));
        ASSERT_TRUE(write_text_file(ht_child, "AIPolicyVerify Off\nCacheEnable public\n", 0644));

        MockSession s_child;
        s_child.set_doc_root(dir);
        s_child.set_request_uri("/public-sub/page.html");
        lsi_param_t ph = {};
        ph.session = s_child.handle();
        EXPECT_EQ(uri_early_cb(&ph), LSI_OK);
        EXPECT_EQ(s_child.get_env_var("modcache"), "");

        unlink(ht_child.c_str());
        unlink(ht_parent.c_str());
        rmdir(sub.c_str());
        rmdir(dir.c_str());
    }

    mod_htaccess_cleanup(&litehttpd_htaccess);
}

TEST(Phase2Security, SixthPassCodexCachePurgeOrderQuotedTtlAndParser)
{
    mock_lsiapi::reset_global_state();
    ASSERT_EQ(litehttpd_htaccess.init_pf(&litehttpd_htaccess), LSI_OK);

    lsi_callback_pf uri_early_cb = nullptr;
    lsi_callback_pf uri_main_cb = nullptr;
    lsi_callback_pf rcvd_hdr_cb = nullptr;
    lsi_callback_pf send_hdr_cb = nullptr;
    for (const lsi_serverhook_t *h = litehttpd_htaccess.serverhook; h && h->cb; ++h) {
        if (h->index == LSI_HKPT_URI_MAP && h->priority < LSI_HOOK_FIRST)
            uri_early_cb = h->cb;
        else if (h->index == LSI_HKPT_URI_MAP && h->priority > LSI_HOOK_NORMAL)
            uri_main_cb = h->cb;
        else if (h->index == LSI_HKPT_RCVD_RESP_HEADER)
            rcvd_hdr_cb = h->cb;
        else if (h->index == LSI_HKPT_SEND_RESP_HEADER)
            send_hdr_cb = h->cb;
    }
    ASSERT_NE(uri_early_cb, nullptr);
    ASSERT_NE(uri_main_cb, nullptr);
    ASSERT_NE(rcvd_hdr_cb, nullptr);
    ASSERT_NE(send_hdr_cb, nullptr);

    /* 1. Rewrite long flag whitelist ([forbidden], [nocase], [qsappend]) vs [E=!VAR] */
    {
        htaccess_directive_t *d_ok = parse_str("RewriteEngine On\n"
                                               "RewriteRule ^/secret$ - [forbidden,last]\n"
                                               "RewriteRule ^/x$ /y [nocase,qsappend,E=FOO:bar]\n");
        ASSERT_NE(d_ok, nullptr);
        EXPECT_EQ(htaccess_rw_directives_need_patched_engine(d_ok), 0);

        MockSession s_forb;
        s_forb.set_request_uri("/secret");
        EXPECT_EQ(rewrite_native_exec(s_forb.handle(), d_ok, nullptr), 403);
        EXPECT_EQ(s_forb.get_status_code(), 403);
        htaccess_directives_free(d_ok);

        htaccess_directive_t *d_unset =
            parse_str("RewriteEngine On\nRewriteRule ^/x$ - [E=!SECRET]\n");
        ASSERT_NE(d_unset, nullptr);
        EXPECT_EQ(htaccess_rw_directives_need_patched_engine(d_unset), 1);
        htaccess_directives_free(d_unset);
    }

    /* 2. <FilesMatch> child evaluation preserves source order (<If> followed by Header) */
    {
        std::string dir = make_temp_dir("p2_fm_order");
        ASSERT_FALSE(dir.empty());
        std::string ht = dir + "/.htaccess";
        ASSERT_TRUE(write_text_file(ht,
                                    "CacheEnable public\n"
                                    "<FilesMatch \"\\.html$\">\n"
                                    "<If \"%{REQUEST_URI} == '/a.html'\">\n"
                                    "Header set Cache-Control \"public, max-age=120\"\n"
                                    "</If>\n"
                                    "Header set Cache-Control \"no-store\"\n"
                                    "</FilesMatch>\n",
                                    0644));

        MockSession s;
        s.set_doc_root(dir);
        s.set_request_uri("/a.html");
        lsi_param_t p = {};
        p.session = s.handle();
        EXPECT_EQ(uri_early_cb(&p), LSI_OK);
        EXPECT_EQ(uri_main_cb(&p), LSI_OK);
        lsi_session_set_status(s.handle(), 200);
        EXPECT_EQ(rcvd_hdr_cb(&p), LSI_OK);
        EXPECT_EQ(s.get_response_header("X-LiteSpeed-Cache-Control"), "no-cache");
        EXPECT_EQ(s.get_env_var("modcache"), "0");
        EXPECT_EQ(s.get_env_var("cache-control"), "no-cache");
        EXPECT_EQ(send_hdr_cb(&p), LSI_OK);
        EXPECT_EQ(s.get_response_header("Cache-Control"), "no-store");

        unlink(ht.c_str());
        rmdir(dir.c_str());
    }

    /* 3. Non-lookup method (POST) preserves X-LiteSpeed-Purge by skipping modcache=0 */
    {
        std::string dir = make_temp_dir("p2_post_purge");
        ASSERT_FALSE(dir.empty());
        std::string ht = dir + "/.htaccess";
        ASSERT_TRUE(write_text_file(ht,
                                    "RewriteEngine On\n"
                                    "RewriteRule .* - [E=Cache-Control:no-cache]\n",
                                    0644));

        MockSession s_post;
        s_post.set_doc_root(dir);
        s_post.set_method("POST");
        s_post.set_request_uri("/wp-admin/post.php");
        s_post.add_response_header("X-LiteSpeed-Purge", "*");
        lsi_param_t pp = {};
        pp.session = s_post.handle();
        EXPECT_EQ(uri_early_cb(&pp), LSI_OK);
        EXPECT_EQ(s_post.get_env_var("cache-control"), "no-cache");
        EXPECT_EQ(s_post.get_env_var("modcache"), "");
        EXPECT_EQ(uri_main_cb(&pp), LSI_OK);
        EXPECT_EQ(s_post.get_env_var("cache-control"), "no-cache");
        EXPECT_EQ(s_post.get_env_var("modcache"), "");
        lsi_session_set_status(s_post.handle(), 200);
        EXPECT_EQ(rcvd_hdr_cb(&pp), LSI_OK);
        EXPECT_EQ(s_post.get_env_var("modcache"), "");
        EXPECT_EQ(s_post.get_response_header("X-LiteSpeed-Purge"), "*");

        MockSession s_get;
        s_get.set_doc_root(dir);
        s_get.set_method("GET");
        s_get.set_request_uri("/wp-admin/post.php");
        lsi_param_t pg = {};
        pg.session = s_get.handle();
        EXPECT_EQ(uri_early_cb(&pg), LSI_OK);
        EXPECT_EQ(s_get.get_env_var("cache-control"), "no-cache");
        EXPECT_EQ(s_get.get_env_var("modcache"), "0");

        unlink(ht.c_str());
        rmdir(dir.c_str());
    }

    /* 3b. GET purge response (CacheEnable public + X-LiteSpeed-Purge + no-cache) keeps
     * X-LiteSpeed-Cache-Control: no-cache WITHOUT setting cache-control/modcache env in
     * RCVD_RESP_HEADER (which would call clearHooksOnly() before OLS createEntry). */
    {
        std::string dir = make_temp_dir("p2_get_purge");
        ASSERT_FALSE(dir.empty());
        std::string ht = dir + "/.htaccess";
        ASSERT_TRUE(write_text_file(ht, "CacheEnable public\nCacheMaxExpire 600\n", 0644));

        MockSession s_gp;
        s_gp.set_doc_root(dir);
        s_gp.set_method("GET");
        s_gp.set_request_uri("/pub/probe.php");
        s_gp.set_query_string("purge=1");
        s_gp.add_response_header("X-LiteSpeed-Purge", "*");
        s_gp.add_response_header("X-LiteSpeed-Cache-Control", "no-cache");
        lsi_param_t pgp = {};
        pgp.session = s_gp.handle();
        EXPECT_EQ(uri_early_cb(&pgp), LSI_OK);
        EXPECT_EQ(uri_main_cb(&pgp), LSI_OK);
        lsi_session_set_status(s_gp.handle(), 200);
        EXPECT_EQ(rcvd_hdr_cb(&pgp), LSI_OK);
        EXPECT_EQ(s_gp.get_response_header("X-LiteSpeed-Cache-Control"), "no-cache");
        EXPECT_EQ(s_gp.get_response_header("X-LiteSpeed-Purge"), "*");
        EXPECT_EQ(s_gp.get_env_var("cache-control"), "");
        EXPECT_EQ(s_gp.get_env_var("modcache"), "");

        MockSession s_gp2;
        s_gp2.set_doc_root(dir);
        s_gp2.set_method("GET");
        s_gp2.set_request_uri("/pub/probe.php");
        s_gp2.add_response_header("X-LiteSpeed-Purge2", "public,tag=t1");
        s_gp2.add_response_header("Cache-Control", "private, no-store");
        lsi_param_t pgp2 = {};
        pgp2.session = s_gp2.handle();
        EXPECT_EQ(uri_early_cb(&pgp2), LSI_OK);
        EXPECT_EQ(uri_main_cb(&pgp2), LSI_OK);
        lsi_session_set_status(s_gp2.handle(), 200);
        EXPECT_EQ(rcvd_hdr_cb(&pgp2), LSI_OK);
        EXPECT_EQ(s_gp2.get_response_header("X-LiteSpeed-Cache-Control"), "no-cache");
        EXPECT_EQ(s_gp2.get_response_header("X-LiteSpeed-Purge2"), "public,tag=t1");
        EXPECT_EQ(s_gp2.get_env_var("cache-control"), "");
        EXPECT_EQ(s_gp2.get_env_var("modcache"), "");

        unlink(ht.c_str());
        rmdir(dir.c_str());
    }

    /* 4. Snapshot/restore Cache-Control around rcvd_hdr + single Header append + HIT path */
    {
        std::string dir = make_temp_dir("p2_cc_snap");
        ASSERT_FALSE(dir.empty());
        std::string ht = dir + "/.htaccess";
        ASSERT_TRUE(write_text_file(ht,
                                    "CacheEnable public\n"
                                    "<If \"%{HTTP:X-Vip} == '1'\">\n"
                                    "Header append Cache-Control \"max-age=60\"\n"
                                    "</If>\n",
                                    0644));

        /* Miss path: upstream has Cache-Control: public; must not leak append before createEntry */
        MockSession s_miss;
        s_miss.set_doc_root(dir);
        s_miss.set_request_uri("/page");
        s_miss.add_request_header("X-Vip", "1");
        s_miss.add_response_header("Cache-Control", "public");
        lsi_param_t pm = {};
        pm.session = s_miss.handle();
        EXPECT_EQ(uri_early_cb(&pm), LSI_OK);
        EXPECT_EQ(uri_main_cb(&pm), LSI_OK);
        lsi_session_set_status(s_miss.handle(), 200);
        EXPECT_EQ(rcvd_hdr_cb(&pm), LSI_OK);
        EXPECT_EQ(s_miss.get_response_header("X-LiteSpeed-Cache-Control"), "public,max-age=3600");
        EXPECT_EQ(s_miss.get_response_header("Cache-Control"), "public");
        EXPECT_EQ(send_hdr_cb(&pm), LSI_OK);
        EXPECT_EQ(s_miss.get_response_header("Cache-Control"), "public, max-age=60");

        /* Simulated HIT path: rcvd_hdr_cb never ran; local cache HIT skips X-LiteSpeed-*
         * while still applying conditional Header append Cache-Control and keeping
         * X-LiteSpeed-Cache-Control untouched. */
        MockSession s_hit;
        s_hit.set_doc_root(dir);
        s_hit.set_request_uri("/page");
        s_hit.set_req_handler_type("module");
        s_hit.add_request_header("X-Vip", "1");
        s_hit.add_response_header("X-LiteSpeed-Cache", "hit");
        s_hit.add_response_header("X-LiteSpeed-Cache-Control", "public,max-age=3600");
        s_hit.add_response_header("Cache-Control", "public");
        lsi_param_t ph = {};
        ph.session = s_hit.handle();
        EXPECT_EQ(uri_early_cb(&ph), LSI_OK);
        EXPECT_EQ(uri_main_cb(&ph), LSI_OK);
        lsi_session_set_status(s_hit.handle(), 200);
        EXPECT_EQ(send_hdr_cb(&ph), LSI_OK);
        EXPECT_EQ(s_hit.get_response_header("X-LiteSpeed-Cache-Control"), "public,max-age=3600");
        EXPECT_EQ(s_hit.get_response_header("Cache-Control"), "public, max-age=60");

        unlink(ht.c_str());
        rmdir(dir.c_str());
    }

    /* 5. Quoted zero TTL (max-age="0", s-maxage='0', max-age=00) vetoes storage */
    {
        EXPECT_EQ(
            cache_bridge_value_is_optout("public, max-age=\"0\"", strlen("public, max-age=\"0\"")),
            1);
        EXPECT_EQ(
            cache_bridge_value_is_optout("public, s-maxage='0'", strlen("public, s-maxage='0'")),
            1);
        EXPECT_EQ(cache_bridge_value_is_optout("public, max-age=00", strlen("public, max-age=00")),
                  1);
        EXPECT_EQ(cache_bridge_value_is_optout("public, max-age=\"60\"",
                                               strlen("public, max-age=\"60\"")),
                  0);

        std::string dir = make_temp_dir("p2_quoted_ttl");
        ASSERT_FALSE(dir.empty());
        std::string ht = dir + "/.htaccess";
        ASSERT_TRUE(write_text_file(ht, "CacheEnable public\n", 0644));

        MockSession s;
        s.set_doc_root(dir);
        s.set_request_uri("/");
        s.add_response_header("X-LiteSpeed-Cache-Control", "public,max-age=\"0\"");
        lsi_param_t p = {};
        p.session = s.handle();
        EXPECT_EQ(uri_early_cb(&p), LSI_OK);
        EXPECT_EQ(uri_main_cb(&p), LSI_OK);
        lsi_session_set_status(s.handle(), 200);
        EXPECT_EQ(rcvd_hdr_cb(&p), LSI_OK);
        EXPECT_EQ(s.get_response_header("X-LiteSpeed-Cache-Control"), "no-cache");
        EXPECT_EQ(s.get_env_var("modcache"), "0");

        unlink(ht.c_str());
        rmdir(dir.c_str());
    }

    /* 6. Malformed RewriteRule discards pending RewriteConds instead of leaking them */
    {
        htaccess_directive_t *dirs = parse_str("RewriteEngine On\n"
                                               "RewriteCond %{REQUEST_URI} ^/never$\n"
                                               "RewriteRule ^ /out [F,L\n"
                                               "RewriteRule ^/ok$ /target [L]\n");
        ASSERT_NE(dirs, nullptr);

        MockSession s;
        s.set_request_uri("/ok");
        EXPECT_EQ(rewrite_native_exec(s.handle(), dirs, nullptr), 1);
        EXPECT_EQ(s.get_request_uri(), "/target");
        htaccess_directives_free(dirs);
    }

    mod_htaccess_cleanup(&litehttpd_htaccess);
}

TEST(Phase2Security, SeventhPassAdversarialFixes)
{
    mock_lsiapi::reset_global_state();
    ASSERT_EQ(litehttpd_htaccess.init_pf(&litehttpd_htaccess), LSI_OK);

    lsi_callback_pf uri_early_cb = nullptr;
    lsi_callback_pf uri_main_cb = nullptr;
    lsi_callback_pf rcvd_hdr_cb = nullptr;
    lsi_callback_pf send_hdr_cb = nullptr;
    for (const lsi_serverhook_t *h = litehttpd_htaccess.serverhook; h && h->cb; ++h) {
        if (h->index == LSI_HKPT_URI_MAP && h->priority < LSI_HOOK_FIRST)
            uri_early_cb = h->cb;
        else if (h->index == LSI_HKPT_URI_MAP && h->priority > LSI_HOOK_NORMAL)
            uri_main_cb = h->cb;
        else if (h->index == LSI_HKPT_RCVD_RESP_HEADER)
            rcvd_hdr_cb = h->cb;
        else if (h->index == LSI_HKPT_SEND_RESP_HEADER)
            send_hdr_cb = h->cb;
    }
    ASSERT_NE(uri_early_cb, nullptr);
    ASSERT_NE(uri_main_cb, nullptr);
    ASSERT_NE(rcvd_hdr_cb, nullptr);
    ASSERT_NE(send_hdr_cb, nullptr);

    /* 1. Cache-Control: max-age=00, s-maxage=0, s-maxage="0", no-cache="Set-Cookie" veto */
    for (const char *cc : {"public, max-age=00", "public, s-maxage=0", "public, s-maxage=\"0\"",
                           "public, no-cache=\"Set-Cookie, Host\""}) {
        MockSession s;
        s.add_response_header("Cache-Control", cc);
        EXPECT_EQ(htaccess_response_cache_control_vetoes_store(s.handle(), nullptr), 1)
            << "cc=" << cc;

        htaccess_directive_t *dirs = parse_str("CacheEnable public\n");
        ASSERT_NE(dirs, nullptr);
        mod_htaccess_test_prime(s.handle(), dirs);
        lsi_param_t p = {};
        p.session = s.handle();
        EXPECT_EQ(rcvd_hdr_cb(&p), LSI_OK);
        EXPECT_EQ(s.get_response_header("X-LiteSpeed-Cache-Control"), "no-cache") << "cc=" << cc;
        EXPECT_EQ(s.get_env_var("modcache"), "0") << "cc=" << cc;
    }

    /* 2. [E=cache-ctrl:"esi = on"] and [E=Cache-Control:"public,esi=on"] never leak public */
    {
        const char *q_esi = "\"esi = on\"";
        EXPECT_EQ(cache_bridge_value_has_esi_on(q_esi, strlen(q_esi)), 1);

        std::string dir = make_temp_dir("p2_p7_esi_q");
        ASSERT_FALSE(dir.empty());
        std::string ht = dir + "/.htaccess";
        ASSERT_TRUE(write_text_file(ht,
                                    "CacheEnable public\n"
                                    "RewriteEngine On\n"
                                    "RewriteRule ^p1$ /t [E=cache-ctrl:\"esi = on\",L]\n"
                                    "RewriteRule ^p2$ /t [E=Cache-Control:\"public,esi=on\",L]\n",
                                    0644));
        ASSERT_TRUE(write_text_file(dir + "/t", "ok\n", 0644));

        for (const char *u : {"/p1", "/p2"}) {
            MockSession s;
            s.set_doc_root(dir);
            s.set_request_uri(u);
            lsi_param_t p = {};
            p.session = s.handle();
            EXPECT_EQ(uri_early_cb(&p), LSI_OK);
            EXPECT_EQ(uri_main_cb(&p), LSI_OK);
            EXPECT_EQ(s.get_env_var("cache-control"), "no-cache") << "u=" << u;
            EXPECT_EQ(s.get_env_var("modcache"), "0") << "u=" << u;
            lsi_session_set_status(s.handle(), 200);
            EXPECT_EQ(rcvd_hdr_cb(&p), LSI_OK);
            EXPECT_EQ(s.get_response_header("X-LiteSpeed-Cache-Control"), "no-cache") << "u=" << u;
        }
        unlink((dir + "/t").c_str());
        unlink(ht.c_str());
        rmdir(dir.c_str());
    }

    /* 3. Patched-engine symmetry (>4 envs, cond -F/[NV], R=200), fail-closed overflow & multi-rule
     * LSCACHE_VARY_VALUE propagation without false veto */
    {
        htaccess_directive_t *d_many =
            parse_str("RewriteEngine On\n"
                      "RewriteRule .* - [E=A:1,E=B:2,E=C:3,E=D:4,E=Cache-Control:no-cache]\n");
        ASSERT_NE(d_many, nullptr);
        EXPECT_EQ(htaccess_rw_directives_need_patched_engine(d_many), 1);
        MockSession s_many;
        s_many.set_request_uri("/home");
        EXPECT_EQ(rewrite_native_prepare_early_cache(s_many.handle(), d_many, nullptr), 1);
        EXPECT_EQ(rewrite_native_exec(s_many.handle(), d_many, nullptr), 0);
        EXPECT_EQ(s_many.get_env_var("cache-control"), "no-cache");
        EXPECT_EQ(s_many.get_env_var("modcache"), "0");
        htaccess_directives_free(d_many);

        htaccess_directive_t *d_cond_f = parse_str("RewriteEngine On\n"
                                                   "RewriteCond %{REQUEST_URI} -F\n"
                                                   "RewriteRule ^ /target [L]\n");
        ASSERT_NE(d_cond_f, nullptr);
        EXPECT_EQ(htaccess_rw_directives_need_patched_engine(d_cond_f), 1);
        htaccess_directives_free(d_cond_f);

        htaccess_directive_t *d_cond_nv = parse_str("RewriteEngine On\n"
                                                    "RewriteCond %{REQUEST_URI} ^/a [NV]\n"
                                                    "RewriteRule ^ /target [L]\n");
        ASSERT_NE(d_cond_nv, nullptr);
        EXPECT_EQ(htaccess_rw_directives_need_patched_engine(d_cond_nv), 1);
        htaccess_directives_free(d_cond_nv);

        /* Multi-rule LSCACHE_VARY_VALUE append: OLS side-effect mutating session LSCACHE_VARY_VALUE
         * between early and main URI_MAP must NOT cause a false veto, while external change DOES.
         */
        std::string dir = make_temp_dir("p2_p7_vary2");
        ASSERT_FALSE(dir.empty());
        std::string ht = dir + "/.htaccess";
        ASSERT_TRUE(write_text_file(
            ht,
            "CacheEnable public\n"
            "RewriteEngine On\n"
            "RewriteRule .* - [E=Cache-Control:vary=%{ENV:LSCACHE_VARY_VALUE}+webp]\n"
            "RewriteRule .* - [E=Cache-Control:vary=%{ENV:LSCACHE_VARY_VALUE}+mobile]\n",
            0644));

        MockSession s_ok;
        s_ok.set_doc_root(dir);
        s_ok.set_request_uri("/shop");
        s_ok.add_env_var("LSCACHE_VARY_VALUE", "t1");
        lsi_param_t p_ok = {};
        p_ok.session = s_ok.handle();
        EXPECT_EQ(uri_early_cb(&p_ok), LSI_OK);
        EXPECT_EQ(s_ok.get_env_var("cache-control"), "vary=t1+webp+mobile");
        EXPECT_EQ(s_ok.get_env_var("LSCACHE_VARY_VALUE"), "t1+webp+mobile");
        EXPECT_FALSE(s_ok.has_env_var("modcache"));
        /* Re-running main URI_MAP against updated LSCACHE_VARY_VALUE must NOT false-veto */
        EXPECT_EQ(uri_main_cb(&p_ok), LSI_OK);
        EXPECT_FALSE(s_ok.has_env_var("modcache"));
        EXPECT_EQ(s_ok.get_env_var("LSCACHE_VARY_VALUE"), "t1+webp+mobile");

        MockSession s_ext;
        s_ext.set_doc_root(dir);
        s_ext.set_request_uri("/shop");
        s_ext.add_env_var("LSCACHE_VARY_VALUE", "t1");
        lsi_param_t p_ext = {};
        p_ext.session = s_ext.handle();
        EXPECT_EQ(uri_early_cb(&p_ext), LSI_OK);
        s_ext.add_env_var("LSCACHE_VARY_VALUE", "tampered");
        EXPECT_EQ(uri_main_cb(&p_ext), LSI_OK);
        EXPECT_EQ(s_ext.get_env_var("modcache"), "0");
        EXPECT_EQ(s_ext.get_env_var("cache-control"), "no-cache");

        unlink(ht.c_str());
        rmdir(dir.c_str());
    }

    /* 4. URI rewrite targeting <FilesMatch> CacheLookup off / EsiEnable must veto in early hook */
    {
        std::string dir = make_temp_dir("p2_p7_rw_fm");
        ASSERT_FALSE(dir.empty());
        std::string ht = dir + "/.htaccess";
        ASSERT_TRUE(write_text_file(dir + "/wp-login.php", "<?php\n", 0644));
        ASSERT_TRUE(write_text_file(ht,
                                    "CacheEnable public\n"
                                    "RewriteEngine On\n"
                                    "RewriteRule ^alias$ /wp-login.php [L]\n"
                                    "<FilesMatch \"\\.php$\">\n"
                                    "CacheLookup off\n"
                                    "</FilesMatch>\n",
                                    0644));
        MockSession s;
        s.set_doc_root(dir);
        s.set_request_uri("/alias");
        lsi_param_t p = {};
        p.session = s.handle();
        EXPECT_EQ(uri_early_cb(&p), LSI_OK);
        EXPECT_EQ(s.get_env_var("modcache"), "0");
        EXPECT_EQ(s.get_env_var("cache-control"), "no-cache");
        EXPECT_EQ(uri_main_cb(&p), LSI_OK);
        lsi_session_set_status(s.handle(), 200);
        EXPECT_EQ(rcvd_hdr_cb(&p), LSI_OK);
        EXPECT_EQ(s.get_response_header("X-LiteSpeed-Cache-Control"), "no-cache");

        unlink((dir + "/wp-login.php").c_str());
        unlink(ht.c_str());
        rmdir(dir.c_str());
    }

    /* 5. Direct AST <IfModule mod_rewrite.c><FilesMatch> preserves root stage order */
    {
        htaccess_directive_t *dirs = parse_str("CacheEnable public\n"
                                               "<IfModule mod_rewrite.c>\n"
                                               "<FilesMatch \"\\.php$\">\n"
                                               "Header set Cache-Control \"no-store\"\n"
                                               "</FilesMatch>\n"
                                               "</IfModule>\n"
                                               "Header set Cache-Control \"public, max-age=60\"\n");
        ASSERT_NE(dirs, nullptr);
        MockSession s;
        s.set_request_uri("/index.php");
        htaccess_apply_cache_headers_active(s.handle(), dirs,
                                            HTACCESS_CACHE_WALK_HDR_CACHE_CONTROL);
        EXPECT_EQ(s.get_response_header("Cache-Control"), "no-store");
        htaccess_directives_free(dirs);
    }

    mod_htaccess_cleanup(&litehttpd_htaccess);
}

TEST(Phase2Security, PathInfoPrefixBypassesIndexesFallbackErrorDoc404AndSingleArgSetEnv)
{
    mock_lsiapi::reset_global_state();
    ASSERT_EQ(litehttpd_htaccess.init_pf(&litehttpd_htaccess), LSI_OK);

    lsi_callback_pf uri_main_cb = nullptr;
    for (const lsi_serverhook_t *h = litehttpd_htaccess.serverhook; h && h->cb; ++h) {
        if (h->index == LSI_HKPT_URI_MAP && h->priority > LSI_HOOK_NORMAL) {
            uri_main_cb = h->cb;
            break;
        }
    }
    ASSERT_NE(uri_main_cb, nullptr);

    std::string dir = make_temp_dir("p2_pathinfo");
    ASSERT_FALSE(dir.empty());
    std::string uploads = dir + "/uploads";
    ASSERT_EQ(mkdir(uploads.c_str(), 0755), 0);

    std::string f_remote = dir + "/remote.php";
    std::string f_index = dir + "/index.php";
    std::string f_logo = dir + "/logo.png";
    std::string f_probe = uploads + "/probe.php";
    std::string ht_root = dir + "/.htaccess";
    std::string ht_up = uploads + "/.htaccess";

    ASSERT_TRUE(write_text_file(f_remote, "<?php\n", 0644));
    ASSERT_TRUE(write_text_file(f_index, "<?php\n", 0644));
    ASSERT_TRUE(write_text_file(f_logo, "PNG", 0644));
    ASSERT_TRUE(write_text_file(f_probe, "<?php\n", 0644));
    ASSERT_TRUE(write_text_file(ht_up, "php_flag engine off\n", 0644));
    ASSERT_TRUE(write_text_file(ht_root,
                                "Options -Indexes\n"
                                "DirectoryIndex index.php\n"
                                "FallbackResource /index.php\n"
                                "ErrorDocument 404 /index.php/error/404\n"
                                "SetEnv ap_trust_cgilike_cl\n",
                                0644));

    auto run_req = [&](const char *uri) {
        MockSession s;
        s.set_doc_root(dir);
        s.set_request_uri(uri);
        lsi_param_t p = {};
        p.session = s.handle();
        int rc = uri_main_cb(&p);
        return std::make_tuple(rc, s.get_status_code(), s.get_request_uri(),
                               s.has_env_var("ap_trust_cgilike_cl"),
                               s.get_env_var("ap_trust_cgilike_cl"));
    };

    /* 1. Trailing-slash PATH_INFO must not trigger Options -Indexes (403) or FallbackResource */
    {
        auto [rc, status, uri, has_env, env_val] = run_req("/remote.php/dav/files/labadmin/");
        EXPECT_EQ(rc, LSI_OK);
        EXPECT_NE(status, 403);
        EXPECT_EQ(uri, "/remote.php/dav/files/labadmin/");
        EXPECT_TRUE(has_env);
        EXPECT_EQ(env_val, "1");
    }

    /* 2. Non-trailing-slash PATH_INFO must not trigger FallbackResource or ErrorDocument 404 */
    {
        auto [rc, status, uri, has_env, env_val] = run_req("/remote.php/dav/files/labadmin/labdir");
        EXPECT_EQ(rc, LSI_OK);
        EXPECT_NE(status, 404);
        EXPECT_EQ(uri, "/remote.php/dav/files/labadmin/labdir");
        EXPECT_TRUE(has_env);
        EXPECT_EQ(env_val, "1");
    }

    /* 3. Missing directory without FallbackResource denied by Options -Indexes (in dir2 below);
     *    with FallbackResource, an empty existing directory is STILL denied 403 (not fallen back)
     */
    {
        std::string empty_sub = dir + "/empty_sub";
        ASSERT_EQ(mkdir(empty_sub.c_str(), 0755), 0);
        MockSession s;
        s.set_doc_root(dir);
        s.set_request_uri("/empty_sub/");
        s.add_existing_file(dir + "/empty_sub/");
        lsi_param_t p = {};
        p.session = s.handle();
        EXPECT_EQ(uri_main_cb(&p), LSI_DENY);
        EXPECT_EQ(s.get_status_code(), 403);
        rmdir(empty_sub.c_str());
    }

    /* 4. Genuine missing route still triggers FallbackResource */
    {
        auto [rc, status, uri, has_env, env_val] = run_req("/missing-route");
        (void)status;
        (void)has_env;
        (void)env_val;
        EXPECT_EQ(rc, LSI_OK);
        EXPECT_EQ(uri, "/index.php");
    }

    /* 4b. Static non-PHP file with trailing PATH_INFO still falls back to FallbackResource */
    {
        auto [rc, status, uri, has_env, env_val] = run_req("/logo.png/foo");
        (void)status;
        (void)has_env;
        (void)env_val;
        EXPECT_EQ(rc, LSI_OK);
        EXPECT_EQ(uri, "/index.php");
    }

    /* 5. PHP disabled in uploads still blocks PHP PATH_INFO */
    {
        auto [rc, status, uri, has_env, env_val] = run_req("/uploads/probe.php/extra/");
        (void)uri;
        (void)has_env;
        (void)env_val;
        EXPECT_EQ(rc, LSI_DENY);
        EXPECT_EQ(status, 403);
    }

    /* 6. Without FallbackResource, ErrorDocument 404 still triggers for missing route but NOT
     * PATH_INFO; and an internal rewrite onto a trailing-slash PATH_INFO URI does not trigger
     * Options -Indexes. */
    std::string dir2 = make_temp_dir("p2_pathinfo2");
    ASSERT_FALSE(dir2.empty());
    std::string f_remote2 = dir2 + "/remote.php";
    std::string f_index2 = dir2 + "/index.php";
    std::string f_logo2 = dir2 + "/logo.png";
    std::string f_phps2 = dir2 + "/source.phps";
    std::string ht2 = dir2 + "/.htaccess";
    ASSERT_TRUE(write_text_file(f_remote2, "<?php\n", 0644));
    ASSERT_TRUE(write_text_file(f_index2, "<?php\n", 0644));
    ASSERT_TRUE(write_text_file(f_logo2, "PNG", 0644));
    ASSERT_TRUE(write_text_file(f_phps2, "<?php\n", 0644));
    ASSERT_TRUE(write_text_file(ht2,
                                "Options -Indexes\n"
                                "ErrorDocument 404 /index.php/error/404\n"
                                "RewriteEngine On\n"
                                "RewriteRule ^alias/?$ /remote.php/sub/ [L]\n",
                                0644));

    {
        MockSession s;
        s.set_doc_root(dir2);
        s.set_request_uri("/missing-dir/");
        lsi_param_t p = {};
        p.session = s.handle();
        EXPECT_EQ(uri_main_cb(&p), LSI_DENY);
        EXPECT_EQ(s.get_status_code(), 403);
    }
    {
        MockSession s;
        s.set_doc_root(dir2);
        s.set_request_uri("/missing-route");
        lsi_param_t p = {};
        p.session = s.handle();
        EXPECT_EQ(uri_main_cb(&p), LSI_OK);
        EXPECT_EQ(s.get_request_uri(), "/index.php/error/404");
    }
    {
        MockSession s;
        s.set_doc_root(dir2);
        s.set_request_uri("/remote.php/sub");
        lsi_param_t p = {};
        p.session = s.handle();
        EXPECT_EQ(uri_main_cb(&p), LSI_OK);
        EXPECT_EQ(s.get_request_uri(), "/remote.php/sub");
    }
    {
        MockSession s;
        s.set_doc_root(dir2);
        s.set_request_uri("/logo.png/foo");
        lsi_param_t p = {};
        p.session = s.handle();
        EXPECT_EQ(uri_main_cb(&p), LSI_OK);
        EXPECT_EQ(s.get_request_uri(), "/index.php/error/404");
    }
    {
        MockSession s;
        s.set_doc_root(dir2);
        s.set_request_uri("/logo.png/foo/");
        lsi_param_t p = {};
        p.session = s.handle();
        EXPECT_EQ(uri_main_cb(&p), LSI_DENY);
        EXPECT_EQ(s.get_status_code(), 403);
    }
    {
        MockSession s;
        s.set_doc_root(dir2);
        s.set_request_uri("/source.phps/foo");
        lsi_param_t p = {};
        p.session = s.handle();
        EXPECT_EQ(uri_main_cb(&p), LSI_OK);
        EXPECT_EQ(s.get_request_uri(), "/index.php/error/404");
    }
    {
        MockSession s;
        s.set_doc_root(dir2);
        s.set_request_uri("/alias/");
        lsi_param_t p = {};
        p.session = s.handle();
        EXPECT_EQ(uri_main_cb(&p), LSI_OK);
        EXPECT_EQ(s.get_request_uri(), "/remote.php/sub/");
    }
    /* Active OLS context mapping /remote.php/ to an alias directory must override
     * docroot/remote.php so Options -Indexes still blocks autoindex on /remote.php/sub/ */
    {
        std::string alias_dir = make_temp_dir("p2_alias_dir");
        ASSERT_FALSE(alias_dir.empty());
        MockSession s;
        s.set_doc_root(dir2);
        s.set_mapped_context("/remote.php/", alias_dir + "/");
        s.set_request_uri("/remote.php/sub/");
        lsi_param_t p = {};
        p.session = s.handle();
        EXPECT_EQ(uri_main_cb(&p), LSI_DENY);
        EXPECT_EQ(s.get_status_code(), 403);
        rmdir(alias_dir.c_str());
    }
    /* Regex OLS context mapping must refuse PATH_INFO docroot fallback and keep 403 */
    {
        std::string rx_dir = make_temp_dir("p2_rx_dir");
        ASSERT_FALSE(rx_dir.empty());
        MockSession s;
        s.set_doc_root(dir2);
        s.set_mapped_context("exp:^/remote\\.php/.*", rx_dir + "/");
        s.set_request_uri("/remote.php/sub/");
        lsi_param_t p = {};
        p.session = s.handle();
        EXPECT_EQ(uri_main_cb(&p), LSI_DENY);
        EXPECT_EQ(s.get_status_code(), 403);
        rmdir(rx_dir.c_str());
    }
    /* When .php is configured static (text/plain), FallbackResource & ErrorDocument 404 still fire
     */
    {
        MockSession s;
        s.set_doc_root(dir);
        s.set_suffix_mime("php", "text/plain");
        s.set_request_uri("/remote.php/dav/labdir");
        lsi_param_t p = {};
        p.session = s.handle();
        EXPECT_EQ(uri_main_cb(&p), LSI_OK);
        EXPECT_EQ(s.get_request_uri(), "/index.php");
    }
    {
        MockSession s;
        s.set_doc_root(dir2);
        s.set_suffix_mime("php", "text/plain");
        s.set_request_uri("/remote.php/dav/labdir");
        lsi_param_t p = {};
        p.session = s.handle();
        EXPECT_EQ(uri_main_cb(&p), LSI_OK);
        EXPECT_EQ(s.get_request_uri(), "/index.php/error/404");
    }

    unlink(ht2.c_str());
    unlink(f_remote2.c_str());
    unlink(f_index2.c_str());
    unlink(f_logo2.c_str());
    unlink(f_phps2.c_str());
    rmdir(dir2.c_str());

    unlink(ht_up.c_str());
    unlink(f_probe.c_str());
    rmdir(uploads.c_str());
    unlink(ht_root.c_str());
    unlink(f_remote.c_str());
    unlink(f_index.c_str());
    unlink(f_logo.c_str());
    rmdir(dir.c_str());

    mod_htaccess_cleanup(&litehttpd_htaccess);
}

TEST(Phase2Security, NextcloudLoginReferrerPolicyPathInfoVsPrettyUrl)
{
    mock_lsiapi::reset_global_state();
    ASSERT_EQ(litehttpd_htaccess.init_pf(&litehttpd_htaccess), LSI_OK);

    lsi_callback_pf uri_main_cb = nullptr;
    lsi_callback_pf send_hdr_cb = nullptr;
    for (const lsi_serverhook_t *h = litehttpd_htaccess.serverhook; h && h->cb; ++h) {
        if (h->index == LSI_HKPT_URI_MAP && h->priority > LSI_HOOK_NORMAL)
            uri_main_cb = h->cb;
        else if (h->index == LSI_HKPT_SEND_RESP_HEADER)
            send_hdr_cb = h->cb;
    }
    ASSERT_NE(uri_main_cb, nullptr);
    ASSERT_NE(send_hdr_cb, nullptr);

    std::string dir = make_temp_dir("p2_nc_login_pi");
    ASSERT_FALSE(dir.empty());
    std::string f_index = dir + "/index.php";
    std::string sub = dir + "/nextcloud";
    ASSERT_EQ(mkdir(sub.c_str(), 0755), 0);
    std::string f_sub_index = sub + "/index.php";
    std::string ht = dir + "/.htaccess";
    std::string ht_sub = sub + "/.htaccess";
    const char *nc_rules = "<IfModule mod_rewrite.c>\n"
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
                           "</Else>\n";
    ASSERT_TRUE(write_text_file(f_index, "<?php\n", 0644));
    ASSERT_TRUE(write_text_file(f_sub_index, "<?php\n", 0644));
    ASSERT_TRUE(write_text_file(ht, nc_rules, 0644));
    ASSERT_TRUE(write_text_file(ht_sub, nc_rules, 0644));

    /* 1. /index.php/login keeps PATH_INFO -> <If> matches -> same-origin */
    {
        MockSession s;
        s.set_doc_root(dir);
        s.set_suffix_mime("php", "application/x-httpd-php");
        s.set_request_uri("/index.php/login");
        lsi_param_t p = {};
        p.session = s.handle();
        EXPECT_EQ(uri_main_cb(&p), LSI_OK);
        EXPECT_EQ(s.get_request_uri(), "/index.php/login");
        lsi_session_set_status(s.handle(), 200);
        EXPECT_EQ(send_hdr_cb(&p), LSI_OK);
        EXPECT_EQ(s.get_response_header("Referrer-Policy"), "same-origin");
    }

    /* 2. /login rewrites to /index.php -> <Else> matches -> no-referrer */
    {
        MockSession s;
        s.set_doc_root(dir);
        s.set_suffix_mime("php", "application/x-httpd-php");
        s.set_request_uri("/login");
        lsi_param_t p = {};
        p.session = s.handle();
        EXPECT_EQ(uri_main_cb(&p), LSI_OK);
        EXPECT_EQ(s.get_request_uri(), "/index.php");
        lsi_session_set_status(s.handle(), 200);
        EXPECT_EQ(send_hdr_cb(&p), LSI_OK);
        EXPECT_EQ(s.get_response_header("Referrer-Policy"), "no-referrer");
    }

    /* 3. /nextcloud/index.php/login stays at /nextcloud/index.php/login (no redirect loop) */
    {
        MockSession s;
        s.set_doc_root(dir);
        s.set_suffix_mime("php", "application/x-httpd-php");
        s.set_request_uri("/nextcloud/index.php/login");
        lsi_param_t p = {};
        p.session = s.handle();
        EXPECT_EQ(uri_main_cb(&p), LSI_OK);
        EXPECT_EQ(s.get_request_uri(), "/nextcloud/index.php/login");
        lsi_session_set_status(s.handle(), 200);
        EXPECT_EQ(send_hdr_cb(&p), LSI_OK);
        EXPECT_EQ(s.get_response_header("Referrer-Policy"), "same-origin");
    }

    unlink(ht_sub.c_str());
    unlink(f_sub_index.c_str());
    rmdir(sub.c_str());
    unlink(ht.c_str());
    unlink(f_index.c_str());
    rmdir(dir.c_str());

    mod_htaccess_cleanup(&litehttpd_htaccess);
}

TEST(Phase2Security, CrossDirRewriteDestinationCacheConditionsVetoEarlyLookup)
{
    struct ScopedTtlOff {
        ScopedTtlOff()
        {
            setenv("HTACCESS_STAT_CACHE_TTL_MS", "0", 1);
        }
        ~ScopedTtlOff()
        {
            unsetenv("HTACCESS_STAT_CACHE_TTL_MS");
        }
    } ttl_off;
    mock_lsiapi::reset_global_state();
    ASSERT_EQ(litehttpd_htaccess.init_pf(&litehttpd_htaccess), LSI_OK);

    lsi_callback_pf uri_early_cb = nullptr;
    lsi_callback_pf uri_main_cb = nullptr;
    lsi_callback_pf rcvd_hdr_cb = nullptr;
    for (const lsi_serverhook_t *h = litehttpd_htaccess.serverhook; h && h->cb; ++h) {
        if (h->index == LSI_HKPT_URI_MAP && h->priority < LSI_HOOK_FIRST)
            uri_early_cb = h->cb;
        else if (h->index == LSI_HKPT_URI_MAP && h->priority > LSI_HOOK_NORMAL)
            uri_main_cb = h->cb;
        else if (h->index == LSI_HKPT_RCVD_RESP_HEADER)
            rcvd_hdr_cb = h->cb;
    }
    ASSERT_NE(uri_early_cb, nullptr);
    ASSERT_NE(uri_main_cb, nullptr);
    ASSERT_NE(rcvd_hdr_cb, nullptr);

    std::string dir = make_temp_dir("p2_xdir_cache");
    ASSERT_FALSE(dir.empty());
    std::string acct = dir + "/acct";
    std::string step1 = dir + "/step1";
    std::string blog = dir + "/blog";
    ASSERT_EQ(mkdir(acct.c_str(), 0755), 0);
    ASSERT_EQ(mkdir(step1.c_str(), 0755), 0);
    ASSERT_EQ(mkdir(blog.c_str(), 0755), 0);

    std::string ht_root = dir + "/.htaccess";
    std::string ht_acct = acct + "/.htaccess";
    std::string ht_step1 = step1 + "/.htaccess";
    std::string f_panel = acct + "/panel.php";
    std::string f_index = dir + "/index.php";
    ASSERT_TRUE(write_text_file(f_panel, "<?php\n", 0644));
    ASSERT_TRUE(write_text_file(f_index, "<?php\n", 0644));

    /* 1. Destination SetEnvIf Cookie -> Cache-Control=no-cache vetoes early lookup (-12) */
    ASSERT_TRUE(write_text_file(ht_root,
                                "CacheEnable public\n"
                                "RewriteEngine On\n"
                                "RewriteRule ^promo$ /acct/panel.php [L]\n"
                                "RewriteRule ^hop$ /step1/go [L]\n"
                                "RewriteRule ^blog/(.*)$ /index.php [L]\n",
                                0644));
    ASSERT_TRUE(write_text_file(ht_step1,
                                "RewriteEngine On\n"
                                "RewriteRule ^go$ /acct/panel.php [L]\n",
                                0644));
    ASSERT_TRUE(
        write_text_file(ht_acct, "SetEnvIf Cookie \"session=\" Cache-Control=no-cache\n", 0644));
    {
        MockSession s;
        s.set_doc_root(dir);
        s.set_request_uri("/promo");
        s.add_request_header("Cookie", "session=xyz");
        lsi_param_t p = {};
        p.session = s.handle();
        EXPECT_EQ(uri_early_cb(&p), LSI_OK);
        EXPECT_EQ(s.get_env_var("modcache"), "0");
        EXPECT_EQ(s.get_env_var("cache-control"), "no-cache");
        EXPECT_EQ(uri_main_cb(&p), LSI_OK);
        EXPECT_EQ(s.get_request_uri(), "/acct/panel.php");
        lsi_session_set_status(s.handle(), 200);
        EXPECT_EQ(rcvd_hdr_cb(&p), LSI_OK);
        EXPECT_EQ(s.get_response_header("X-LiteSpeed-Cache-Control"), "no-cache");
    }

    /* 2. Multi-hop cross-dir chain (/hop -> /step1/go -> /acct/panel.php) also vetoes lookup */
    {
        MockSession s;
        s.set_doc_root(dir);
        s.set_request_uri("/hop");
        s.add_request_header("Cookie", "session=xyz");
        lsi_param_t p = {};
        p.session = s.handle();
        EXPECT_EQ(uri_early_cb(&p), LSI_OK);
        EXPECT_EQ(s.get_env_var("modcache"), "0");
        EXPECT_EQ(s.get_env_var("cache-control"), "no-cache");
    }

    /* 3. Destination-only [E=cache-vary:...] vetoes unvaried source-URI cache lookup */
    ASSERT_TRUE(write_text_file(ht_acct,
                                "RewriteEngine On\n"
                                "RewriteCond %{HTTP_COOKIE} tier=(gold|silver)\n"
                                "RewriteRule ^panel\\.php$ - [E=cache-vary:%1,L]\n",
                                0644));
    {
        MockSession s;
        s.set_doc_root(dir);
        s.set_request_uri("/promo");
        s.add_request_header("Cookie", "tier=gold");
        lsi_param_t p = {};
        p.session = s.handle();
        EXPECT_EQ(uri_early_cb(&p), LSI_OK);
        EXPECT_EQ(s.get_env_var("modcache"), "0");
        EXPECT_EQ(s.get_env_var("cache-control"), "no-cache");
    }

    /* 4. Benign front-controller rewrite (/blog/hello -> /index.php) keeps LSCache enabled */
    {
        MockSession s;
        s.set_doc_root(dir);
        s.set_request_uri("/blog/hello");
        lsi_param_t p = {};
        p.session = s.handle();
        EXPECT_EQ(uri_early_cb(&p), LSI_OK);
        EXPECT_EQ(s.get_env_var("modcache"), "");
    }

    /* 5. Cross-directory FallbackResource -> /acct/panel.php respects destination CacheDisable */
    ASSERT_TRUE(write_text_file(ht_root,
                                "CacheEnable public\n"
                                "FallbackResource /acct/panel.php\n",
                                0644));
    ASSERT_TRUE(write_text_file(ht_acct, "CacheDisable public\n", 0644));
    {
        MockSession s;
        s.set_doc_root(dir);
        s.set_request_uri("/missing-route");
        lsi_param_t p = {};
        p.session = s.handle();
        EXPECT_EQ(uri_early_cb(&p), LSI_OK);
        EXPECT_EQ(s.get_env_var("modcache"), "0");
        EXPECT_EQ(s.get_env_var("cache-control"), "no-cache");
    }

    /* 6. Same-directory DirectoryIndex (and implicit OLS directory index) with <Files index.php>
     *    CacheDisable / EsiEnable vetoes early lookup on "/", AND cross-dir rewrite to /blog/
     *    followed by DirectoryIndex /acct/panel.php inspects /acct/.htaccess before lookup */
    ASSERT_TRUE(write_text_file(ht_root,
                                "CacheEnable public\n"
                                "<Files \"index.php\">\n"
                                "    EsiEnable On\n"
                                "</Files>\n",
                                0644));
    {
        MockSession s;
        s.set_doc_root(dir);
        s.set_request_uri("/");
        lsi_param_t p = {};
        p.session = s.handle();
        EXPECT_EQ(uri_early_cb(&p), LSI_OK);
        EXPECT_EQ(s.get_env_var("modcache"), "0");
        EXPECT_EQ(s.get_env_var("cache-control"), "no-cache");
    }
    {
        std::string ht_blog = blog + "/.htaccess";
        ASSERT_TRUE(write_text_file(ht_root,
                                    "CacheEnable public\n"
                                    "RewriteEngine On\n"
                                    "RewriteRule ^landing$ /blog/ [L]\n",
                                    0644));
        ASSERT_TRUE(write_text_file(ht_blog, "DirectoryIndex /acct/panel.php\n", 0644));
        ASSERT_TRUE(write_text_file(ht_acct,
                                    "SetEnvIf Cookie \"session=\" Cache-Control=no-cache\n", 0644));
        MockSession s;
        s.set_doc_root(dir);
        s.set_request_uri("/landing");
        s.add_request_header("Cookie", "session=abc");
        lsi_param_t p = {};
        p.session = s.handle();
        EXPECT_EQ(uri_early_cb(&p), LSI_OK);
        EXPECT_EQ(s.get_env_var("modcache"), "0");
        EXPECT_EQ(s.get_env_var("cache-control"), "no-cache");
        EXPECT_EQ(uri_main_cb(&p), LSI_OK);
        EXPECT_EQ(s.get_request_uri(), "/acct/panel.php");
        unlink(ht_blog.c_str());
    }

    /* 7. Predicted cross-dir rewrite to SecRuleEngine Off MUST NOT disable ModSecurity on the
     *    original request (e.g. when preempted by Redirect), AND same-dir rewrite from /old to
     *    missing /new continues into FallbackResource /acct/panel.php */
    {
        ASSERT_TRUE(write_text_file(ht_root,
                                    "Redirect 302 /old-redir https://example.com/gone\n"
                                    "FallbackResource /acct/panel.php\n"
                                    "RewriteEngine On\n"
                                    "RewriteRule ^old-redir$ /acct/panel.php [L]\n"
                                    "RewriteRule ^old-missing$ /new-missing [L]\n",
                                    0644));
        ASSERT_TRUE(write_text_file(ht_acct, "SecRuleEngine Off\n", 0644));

        MockSession s_redir;
        s_redir.set_doc_root(dir);
        s_redir.set_request_uri("/old-redir");
        lsi_param_t p = {};
        p.session = s_redir.handle();
        EXPECT_EQ(uri_early_cb(&p), LSI_OK);
        EXPECT_NE(s_redir.get_env_var("modsecurity"), "off");

        MockSession s_fb;
        s_fb.set_doc_root(dir);
        s_fb.set_request_uri("/old-missing");
        p.session = s_fb.handle();
        EXPECT_EQ(uri_main_cb(&p), LSI_OK);
        EXPECT_EQ(s_fb.get_request_uri(), "/acct/panel.php");
    }

    unlink(ht_acct.c_str());
    unlink(ht_step1.c_str());
    unlink(ht_root.c_str());
    unlink(f_panel.c_str());
    unlink(f_index.c_str());
    rmdir(blog.c_str());
    rmdir(step1.c_str());
    rmdir(acct.c_str());
    rmdir(dir.c_str());

    mod_htaccess_cleanup(&litehttpd_htaccess);
}

} /* namespace */
