/**
 * test_phase4_options_indexes.cpp - Module-side Options -Indexes enforcement tests
 *
 * Verifies unified module-level Options -Indexes behavior (replacing deprecated
 * patches/0004-autoindex-403.patch) across stock and custom OLS:
 *   - Trailing slash directory URI (/sub/)
 *   - Trailing slash + query string (/sub/?foo=1)
 *   - Bare existing directory URI without trailing slash (/sub)
 *   - Parent/child directory inheritance (+Indexes / -Indexes)
 *   - Options None
 *   - <If> conditional Options -Indexes
 *   - AllowOverride Indexes enforcement
 *   - Directory with index.html or custom DirectoryIndex allowed (200)
 */
#include <gtest/gtest.h>

#include <cstdlib>
#include <fstream>
#include <string>
#include <sys/stat.h>
#include <unistd.h>

#include "mock_lsiapi.h"

extern "C" {
#include "htaccess_expr.h"
#include "htaccess_parser.h"
#include "ls.h"

extern lsi_module_t litehttpd_htaccess;
int mod_htaccess_cleanup(lsi_module_t *module);
}

namespace {

int run_uri_map(lsi_session_t *session)
{
    const lsi_serverhook_t *h = litehttpd_htaccess.serverhook;
    for (; h && h->cb; ++h) {
        if (h->index == LSI_HKPT_URI_MAP && h->priority == 100) {
            lsi_param_t p{};
            p.session = session;
            return h->cb(&p);
        }
    }
    return LSI_ERROR;
}

int run_hook_at(int hkpt, lsi_session_t *session)
{
    const lsi_serverhook_t *h = litehttpd_htaccess.serverhook;
    for (; h && h->cb; ++h) {
        if (h->index == hkpt) {
            lsi_param_t p{};
            p.session = session;
            return h->cb(&p);
        }
    }
    return LSI_ERROR;
}

void write_file_str(const std::string &path, const std::string &data)
{
    std::ofstream ofs(path, std::ios::binary | std::ios::trunc);
    ASSERT_TRUE(ofs.is_open()) << path;
    ofs << data;
    ASSERT_TRUE(ofs.good());
}

class Phase4OptionsIndexesTest : public ::testing::Test {
  protected:
    void SetUp() override
    {
        mock_lsiapi::reset_global_state();
        ASSERT_EQ(litehttpd_htaccess.init_pf(&litehttpd_htaccess), LSI_OK);
        char tmpl[] = "/tmp/lht_idx_XXXXXX";
        char *d = mkdtemp(tmpl);
        ASSERT_NE(d, nullptr);
        root_ = d;
    }

    void TearDown() override
    {
        mod_htaccess_cleanup(&litehttpd_htaccess);
        if (!root_.empty() && root_.rfind("/tmp/lht_idx_", 0) == 0) {
            std::string cmd = "rm -rf '" + root_ + "'";
            (void)system(cmd.c_str());
        }
    }

    std::string mksub(const std::string &rel)
    {
        std::string full = root_ + "/" + rel;
        EXPECT_EQ(mkdir(full.c_str(), 0755), 0);
        return full;
    }

    std::string root_;
};

TEST_F(Phase4OptionsIndexesTest, TrailingSlashAndQueryStringDenied403)
{
    std::string sub = mksub("listing");
    write_file_str(sub + "/.htaccess", "Options -Indexes\n");

    MockSession s1;
    s1.set_doc_root(root_);
    s1.set_request_uri("/listing/");
    s1.set_status_code(200);
    EXPECT_EQ(run_uri_map(s1.handle()), LSI_DENY);
    EXPECT_EQ(s1.get_status_code(), 403);

    /* Query string must NOT bypass Options -Indexes */
    MockSession s2;
    s2.set_doc_root(root_);
    s2.set_request_uri("/listing/?C=M;O=D");
    s2.set_status_code(200);
    EXPECT_EQ(run_uri_map(s2.handle()), LSI_DENY);
    EXPECT_EQ(s2.get_status_code(), 403);
}

TEST_F(Phase4OptionsIndexesTest, BareDirectoryWithoutTrailingSlashDenied403)
{
    std::string sub = mksub("bare_dir");
    write_file_str(sub + "/.htaccess", "Options -Indexes\n");

    MockSession s;
    s.set_doc_root(root_);
    s.set_request_uri("/bare_dir");
    s.set_status_code(200);
    EXPECT_EQ(run_uri_map(s.handle()), LSI_DENY);
    EXPECT_EQ(s.get_status_code(), 403);
}

TEST_F(Phase4OptionsIndexesTest, ParentChildInheritanceAndOptionsNone)
{
    write_file_str(root_ + "/.htaccess", "Options -Indexes\n");
    std::string child_on = mksub("open_dir");
    write_file_str(child_on + "/.htaccess", "Options +Indexes\n");

    std::string child_none = mksub("none_dir");
    write_file_str(child_none + "/.htaccess", "Options None\n");

    MockSession s_open;
    s_open.set_doc_root(root_);
    s_open.set_request_uri("/open_dir/");
    s_open.set_status_code(200);
    EXPECT_EQ(run_uri_map(s_open.handle()), LSI_OK);
    EXPECT_EQ(s_open.get_status_code(), 200);

    MockSession s_none;
    s_none.set_doc_root(root_);
    s_none.set_request_uri("/none_dir/");
    s_none.set_status_code(200);
    EXPECT_EQ(run_uri_map(s_none.handle()), LSI_DENY);
    EXPECT_EQ(s_none.get_status_code(), 403);
}

TEST_F(Phase4OptionsIndexesTest, ConditionalIfOptionsMinusIndexesEnforced)
{
    std::string sub = mksub("cond_dir");
    write_file_str(sub + "/.htaccess", "<If \"true\">\n"
                                       "  Options -Indexes\n"
                                       "</If>\n");

    MockSession s;
    s.set_doc_root(root_);
    s.set_request_uri("/cond_dir/");
    s.set_status_code(200);
    EXPECT_EQ(run_uri_map(s.handle()), LSI_DENY);
    EXPECT_EQ(s.get_status_code(), 403);
}

TEST_F(Phase4OptionsIndexesTest, RespectsAllowOverrideIndexesAndIndexFiles)
{
    std::string sub = mksub("ao_dir");
    write_file_str(sub + "/.htaccess", "Options -Indexes\n");

    /* Without AllowOverride Indexes (only AuthConfig), Options -Indexes ignored */
    MockSession s_blocked_ao;
    s_blocked_ao.set_doc_root(root_);
    s_blocked_ao.set_request_uri("/ao_dir/");
    s_blocked_ao.set_status_code(200);
    s_blocked_ao.add_env_var("HTACCESS_ALLOW_OVERRIDE", "AuthConfig");
    EXPECT_EQ(run_uri_map(s_blocked_ao.handle()), LSI_OK);
    EXPECT_EQ(s_blocked_ao.get_status_code(), 200);

    /* With AllowOverride Indexes, Options -Indexes is enforced */
    MockSession s_allowed_ao;
    s_allowed_ao.set_doc_root(root_);
    s_allowed_ao.set_request_uri("/ao_dir/");
    s_allowed_ao.set_status_code(200);
    s_allowed_ao.add_env_var("HTACCESS_ALLOW_OVERRIDE", "Indexes");
    EXPECT_EQ(run_uri_map(s_allowed_ao.handle()), LSI_DENY);
    EXPECT_EQ(s_allowed_ao.get_status_code(), 403);

    /* When an index file exists, directory request is allowed (200) */
    MockSession s_with_idx;
    s_with_idx.set_doc_root(root_);
    s_with_idx.set_request_uri("/ao_dir/");
    s_with_idx.set_status_code(200);
    s_with_idx.add_existing_file(sub + "/index.html");
    EXPECT_EQ(run_uri_map(s_with_idx.handle()), LSI_OK);
    EXPECT_EQ(s_with_idx.get_status_code(), 200);
}

TEST_F(Phase4OptionsIndexesTest, MultiHopSubdirectoryRewriteAndLoopGuard)
{
    mksub("pub");
    mksub("pub/static");
    mksub("pub/static/frontend");
    mksub("pub/static/frontend/Magento");
    mksub("pub/static/frontend/Magento/blank");
    mksub("pub/static/frontend/Magento/blank/en_US");
    mksub("pub/static/frontend/Magento/blank/en_US/css");
    write_file_str(root_ + "/.htaccess", "RewriteEngine on\n"
                                         "RewriteCond %{REQUEST_URI} !^/pub/\n"
                                         "RewriteRule .* /pub/$0 [L]\n");
    write_file_str(root_ + "/pub/.htaccess",
                   "RewriteEngine on\n"
                   "RewriteRule .* - [E=HTTP_AUTHORIZATION:%{HTTP:Authorization}]\n"
                   "RewriteCond %{REQUEST_FILENAME} !-f\n"
                   "RewriteCond %{REQUEST_FILENAME} !-d\n"
                   "RewriteRule .* index.php [L]\n");
    write_file_str(root_ + "/pub/index.php", "<?php echo 'OK';\n");
    write_file_str(root_ + "/pub/static/.htaccess", "RewriteEngine On\n"
                                                    "RewriteRule ^version.+?/(.+)$ $1 [L]\n");
    std::string css_path = root_ + "/pub/static/frontend/Magento/blank/en_US/css/styles-m.css";
    write_file_str(css_path, "body{margin:0}\n");

    /* Hop 1: /.htaccess -> /pub/static/version12345/...
     * Hop 2: /pub/static/.htaccess -> /pub/static/frontend/.../styles-m.css */
    MockSession s_static;
    s_static.set_doc_root(root_);
    s_static.set_client_ip("10.0.0.1");
    s_static.set_request_uri("/static/version12345/frontend/Magento/blank/en_US/css/styles-m.css");
    s_static.set_status_code(200);
    s_static.add_existing_file(css_path);
    EXPECT_EQ(run_uri_map(s_static.handle()), LSI_OK);
    EXPECT_EQ(s_static.get_status_code(), 200);
    EXPECT_EQ(s_static.get_request_uri(),
              "/pub/static/frontend/Magento/blank/en_US/css/styles-m.css");

    /* Hop 1: /.htaccess -> /pub/rest/V1/integration/admin/token
     * Hop 2: /pub/.htaccess -> /pub/index.php + HTTP_AUTHORIZATION */
    MockSession s_rest;
    s_rest.set_doc_root(root_);
    s_rest.set_client_ip("10.0.0.1");
    s_rest.set_request_uri("/rest/V1/integration/admin/token");
    s_rest.add_request_header("Authorization", "Bearer tok123");
    s_rest.set_status_code(200);
    s_rest.add_existing_file(root_ + "/pub/index.php");
    EXPECT_EQ(run_uri_map(s_rest.handle()), LSI_OK);
    EXPECT_EQ(s_rest.get_status_code(), 200);
    EXPECT_EQ(s_rest.get_request_uri(), "/pub/index.php");
    EXPECT_EQ(s_rest.get_env_var("HTTP_AUTHORIZATION"), "Bearer tok123");

    /* Mutual ping-pong loop across subdirectories fails closed with HTTP 500 */
    mksub("loop_a");
    mksub("loop_b");
    write_file_str(root_ + "/loop_a/.htaccess",
                   "RewriteEngine On\nRewriteRule ^x$ /loop_b/x [L]\n");
    write_file_str(root_ + "/loop_b/.htaccess",
                   "RewriteEngine On\nRewriteRule ^x$ /loop_a/x [L]\n");
    MockSession s_loop;
    s_loop.set_doc_root(root_);
    s_loop.set_client_ip("10.0.0.1");
    s_loop.set_request_uri("/loop_a/x");
    s_loop.set_status_code(200);
    EXPECT_EQ(run_uri_map(s_loop.handle()), LSI_DENY);
    EXPECT_EQ(s_loop.get_status_code(), 500);

    /* InheritDownBefore in parent directory propagates past child MaxRedirects=10 into grandchild
     */
    mksub("inh");
    mksub("inh/mid");
    mksub("inh/mid/deep");
    write_file_str(root_ + "/inh/.htaccess", "RewriteEngine On\n"
                                             "RewriteOptions InheritDownBefore\n"
                                             "RewriteCond %{REQUEST_URI} !^/inh/mid/deep/\n"
                                             "RewriteRule ^v1/(.+)$ /inh/mid/deep/$1 [L]\n"
                                             "RewriteRule ^mid/deep/parent-block$ - [F,L]\n");
    write_file_str(root_ + "/inh/mid/.htaccess", "RewriteEngine On\n"
                                                 "RewriteOptions MaxRedirects=10\n"
                                                 "RewriteRule ^unused$ - [L]\n");
    write_file_str(root_ + "/inh/mid/deep/.htaccess", "RewriteEngine On\n"
                                                      "RewriteRule ^asset\\.css$ final.css [L]\n"
                                                      "RewriteRule ^parent-block$ final.css [L]\n");
    write_file_str(root_ + "/inh/mid/deep/final.css", "a{color:#000}\n");
    MockSession s_inh;
    s_inh.set_doc_root(root_);
    s_inh.set_client_ip("10.0.0.1");
    s_inh.set_request_uri("/inh/v1/asset.css");
    s_inh.set_status_code(200);
    s_inh.add_existing_file(root_ + "/inh/mid/deep/final.css");
    EXPECT_EQ(run_uri_map(s_inh.handle()), LSI_OK);
    EXPECT_EQ(s_inh.get_status_code(), 200);
    EXPECT_EQ(s_inh.get_request_uri(), "/inh/mid/deep/final.css");

    MockSession s_inh_grand;
    s_inh_grand.set_doc_root(root_);
    s_inh_grand.set_client_ip("10.0.0.1");
    s_inh_grand.set_request_uri("/inh/mid/deep/parent-block");
    s_inh_grand.set_status_code(200);
    s_inh_grand.add_existing_file(root_ + "/inh/mid/deep/final.css");
    EXPECT_EQ(run_uri_map(s_inh_grand.handle()), LSI_DENY);
    EXPECT_EQ(s_inh_grand.get_status_code(), 403);

    /* InheritDown declared in child applies ONLY to child's descendants, NOT pulling in parent */
    mksub("inh_down_only");
    mksub("inh_down_only/child");
    mksub("inh_down_only/child/grand");
    write_file_str(root_ + "/inh_down_only/.htaccess",
                   "RewriteEngine On\nRewriteRule ^child/ok\\.txt$ - [F,L]\n");
    write_file_str(root_ + "/inh_down_only/child/.htaccess",
                   "RewriteEngine On\n"
                   "RewriteOptions InheritDown\n"
                   "RewriteRule ^grand/from-child$ /inh_down_only/child/ok.txt [L]\n");
    write_file_str(root_ + "/inh_down_only/child/grand/.htaccess",
                   "RewriteEngine On\nRewriteRule ^other$ - [L]\n");
    write_file_str(root_ + "/inh_down_only/child/ok.txt", "ok\n");
    MockSession s_down_child;
    s_down_child.set_doc_root(root_);
    s_down_child.set_client_ip("10.0.0.1");
    s_down_child.set_request_uri("/inh_down_only/child/ok.txt");
    s_down_child.set_status_code(200);
    s_down_child.add_existing_file(root_ + "/inh_down_only/child/ok.txt");
    EXPECT_EQ(run_uri_map(s_down_child.handle()), LSI_OK);
    EXPECT_EQ(s_down_child.get_status_code(), 200);

    MockSession s_down_grand;
    s_down_grand.set_doc_root(root_);
    s_down_grand.set_client_ip("10.0.0.1");
    s_down_grand.set_request_uri("/inh_down_only/child/grand/from-child");
    s_down_grand.set_status_code(200);
    s_down_grand.add_existing_file(root_ + "/inh_down_only/child/ok.txt");
    EXPECT_EQ(run_uri_map(s_down_grand.handle()), LSI_OK);
    EXPECT_EQ(s_down_grand.get_request_uri(), "/inh_down_only/child/ok.txt");

    /* Child RewriteOptions InheritBefore runs parent's deny RewriteRule BEFORE child's rule */
    mksub("inh_before");
    mksub("inh_before/sub");
    write_file_str(root_ + "/inh_before/.htaccess", "RewriteEngine On\n"
                                                    "RewriteRule ^sub/blocked\\.txt$ - [F,L]\n");
    write_file_str(root_ + "/inh_before/sub/.htaccess",
                   "RewriteEngine On\n"
                   "RewriteOptions InheritBefore\n"
                   "RewriteRule ^blocked\\.txt$ allowed.txt [L]\n");
    write_file_str(root_ + "/inh_before/sub/allowed.txt", "ok\n");
    MockSession s_inh_before;
    s_inh_before.set_doc_root(root_);
    s_inh_before.set_client_ip("10.0.0.1");
    s_inh_before.set_request_uri("/inh_before/sub/blocked.txt");
    s_inh_before.set_status_code(200);
    s_inh_before.add_existing_file(root_ + "/inh_before/sub/allowed.txt");
    EXPECT_EQ(run_uri_map(s_inh_before.handle()), LSI_DENY);
    EXPECT_EQ(s_inh_before.get_status_code(), 403);

    /* Exact 10-hop chain landing in a directory with non-matching RewriteRule succeeds (200),
     * while an 11-hop chain fails closed (500). */
    for (int i = 0; i <= 11; i++) {
        mksub("c" + std::to_string(i));
    }
    for (int i = 0; i < 10; i++) {
        write_file_str(root_ + "/c" + std::to_string(i) + "/.htaccess",
                       "RewriteEngine On\nRewriteRule ^item$ /c" + std::to_string(i + 1) +
                           "/item [L]\n");
    }
    write_file_str(root_ + "/c10/.htaccess",
                   "RewriteEngine On\nRewriteRule ^extra$ /c11/extra [L]\n");
    write_file_str(root_ + "/c10/item", "ok10\n");

    MockSession s_ten;
    s_ten.set_doc_root(root_);
    s_ten.set_client_ip("10.0.0.1");
    s_ten.set_request_uri("/c0/item");
    s_ten.set_status_code(200);
    s_ten.add_existing_file(root_ + "/c10/item");
    EXPECT_EQ(run_uri_map(s_ten.handle()), LSI_OK);
    EXPECT_EQ(s_ten.get_status_code(), 200);
    EXPECT_EQ(s_ten.get_request_uri(), "/c10/item");

    /* Turn /c10/.htaccess into an 11th matching hop -> HTTP 500 */
    write_file_str(root_ + "/c10/.htaccess",
                   "RewriteEngine On\nRewriteRule ^item$ /c11/item [L]\n");
    write_file_str(root_ + "/c11/item", "ok11\n");
    mod_htaccess_cleanup(&litehttpd_htaccess);
    ASSERT_EQ(litehttpd_htaccess.init_pf(&litehttpd_htaccess), LSI_OK);

    MockSession s_eleven;
    s_eleven.set_doc_root(root_);
    s_eleven.set_client_ip("10.0.0.1");
    s_eleven.set_request_uri("/c0/item");
    s_eleven.set_status_code(200);
    s_eleven.add_existing_file(root_ + "/c11/item");
    EXPECT_EQ(run_uri_map(s_eleven.handle()), LSI_DENY);
    EXPECT_EQ(s_eleven.get_status_code(), 500);
}

TEST_F(Phase4OptionsIndexesTest, DisabledPhpHtmlIndexRewriteStillEnforcesTargetFilesAcl)
{
    /* 1. Direct request (>15 bytes URI to exercise heap reallocation under ASan)
     *    denied by <Files "index.html"> */
    mksub("wp-content");
    std::string sub = mksub("wp-content/uploads_acl");
    write_file_str(sub + "/index.html", "<h1>secret-index</h1>\n");
    write_file_str(sub + "/.htaccess", "php_flag engine off\n"
                                       "<Files \"index.html\">\n"
                                       "    Require all denied\n"
                                       "</Files>\n");

    MockSession s;
    s.set_doc_root(root_);
    s.set_client_ip("10.0.0.1");
    s.set_request_uri("/wp-content/uploads_acl/");
    s.set_status_code(200);
    s.add_existing_file(sub + "/index.html");
    EXPECT_EQ(run_uri_map(s.handle()), LSI_OK);
    s.set_request_uri("/wp-content/uploads_acl/index.html");
    EXPECT_EQ(run_hook_at(LSI_HKPT_HTTP_AUTH, s.handle()), LSI_DENY);
    EXPECT_EQ(s.get_status_code(), 403);

    /* 2. Cross-directory internal RewriteRule -> directory with disabled PHP + index.html
     *    denied by top-level URI-dependent Require expr */
    std::string sub_expr = mksub("wp-content/uploads_expr");
    write_file_str(sub_expr + "/index.html", "<h1>expr-protected</h1>\n");
    write_file_str(sub_expr + "/.htaccess",
                   "php_flag engine off\n"
                   "Require expr \"%{REQUEST_URI} != '/wp-content/uploads_expr/index.html'\"\n");

    /* 3. Cross-directory internal RewriteRule -> directory with disabled PHP + index.html
     *    denied by URI-dependent <If> ACL */
    std::string sub_if = mksub("wp-content/uploads_if");
    write_file_str(sub_if + "/index.html", "<h1>if-protected</h1>\n");
    write_file_str(sub_if + "/.htaccess", "php_flag engine off\n"
                                          "<If \"%{REQUEST_URI} =~ /index\\.html$/\">\n"
                                          "    Require all denied\n"
                                          "</If>\n");

    write_file_str(root_ + "/.htaccess", "RewriteEngine On\n"
                                         "RewriteRule ^go-expr$ /wp-content/uploads_expr/ [L]\n"
                                         "RewriteRule ^go-if$ /wp-content/uploads_if/ [L]\n");

    /* 4. Same-directory internal RewriteRule -> directory with disabled PHP + Options -Indexes
     *    + SetEnvIf Request_URI + <RequireNone> Require env */
    std::string sub_same = mksub("wp-content/uploads_same");
    write_file_str(sub_same + "/index.html", "<h1>same-protected</h1>\n");
    write_file_str(sub_same + "/allowed.txt", "ok\n");
    write_file_str(sub_same + "/.htaccess", "Options -Indexes\n"
                                            "php_flag engine off\n"
                                            "RewriteEngine On\n"
                                            "RewriteRule ^enter$ /wp-content/uploads_same/ [L]\n"
                                            "SetEnvIf Request_URI \"index\\.html$\" DENY_IDX=1\n"
                                            "<RequireAll>\n"
                                            "    Require all granted\n"
                                            "    <RequireNone>\n"
                                            "        Require env DENY_IDX\n"
                                            "    </RequireNone>\n"
                                            "</RequireAll>\n");

    /* 5. Stale SetEnvIf Request_URI "/$" SAFE=1 from directory URI must NOT carry over
     *    to authorize /wp-content/uploads_stale/index.html after HTML index pinning */
    std::string sub_stale = mksub("wp-content/uploads_stale");
    write_file_str(sub_stale + "/index.html", "<h1>stale-env-protected</h1>\n");
    write_file_str(sub_stale + "/.htaccess", "php_flag engine off\n"
                                             "SetEnvIf Request_URI \"/$\" SAFE_DIR_ONLY=1\n"
                                             "Require env SAFE_DIR_ONLY\n");

    /* 6. SetEnvIf regex backtracking limit failure fails closed (500) rather than
     *    skipping a rule that marks requests for denial */
    std::string sub_rx = mksub("wp-content/uploads_rx");
    write_file_str(sub_rx + "/safe.txt", "safe\n");
    write_file_str(sub_rx + "/.htaccess", "SetEnvIf Request_URI \"(a+)+$\" DENY_BAD=1\n"
                                          "<RequireAll>\n"
                                          "    Require all granted\n"
                                          "    <RequireNone>\n"
                                          "        Require env DENY_BAD\n"
                                          "    </RequireNone>\n"
                                          "</RequireAll>\n");

    /* 7. Conditional SetEnvIf !DENY_PIN unset on "/$" rolls back to DENY_PIN=1
     *    when HTML index pinning switches URI to index.html */
    std::string sub_unset = mksub("wp-content/uploads_unset");
    write_file_str(sub_unset + "/index.html", "<h1>unset-protected</h1>\n");
    write_file_str(sub_unset + "/.htaccess", "php_flag engine off\n"
                                             "SetEnvIf Remote_Addr \".*\" DENY_PIN=1\n"
                                             "SetEnvIf Request_URI \"/$\" !DENY_PIN\n"
                                             "<RequireAll>\n"
                                             "    Require all granted\n"
                                             "    <RequireNone>\n"
                                             "        Require env DENY_PIN\n"
                                             "    </RequireNone>\n"
                                             "</RequireAll>\n");

    /* 8. <If> matching index.html setting a denial env var executes BEFORE RequireNone
     *    on HTML index pinning */
    std::string sub_ifenv = mksub("wp-content/uploads_ifenv");
    write_file_str(sub_ifenv + "/index.html", "<h1>ifenv-protected</h1>\n");
    write_file_str(sub_ifenv + "/.htaccess", "php_flag engine off\n"
                                             "<If \"%{REQUEST_URI} =~ /index\\.html$/\">\n"
                                             "    SetEnv DENY_IF_ENV 1\n"
                                             "</If>\n"
                                             "<RequireAll>\n"
                                             "    Require all granted\n"
                                             "    <RequireNone>\n"
                                             "        Require env DENY_IF_ENV\n"
                                             "    </RequireNone>\n"
                                             "</RequireAll>\n");

    mod_htaccess_cleanup(&litehttpd_htaccess);
    ASSERT_EQ(litehttpd_htaccess.init_pf(&litehttpd_htaccess), LSI_OK);

    MockSession s_expr;
    s_expr.set_doc_root(root_);
    s_expr.set_client_ip("10.0.0.1");
    s_expr.set_request_uri("/go-expr");
    s_expr.set_status_code(200);
    s_expr.add_existing_file(sub_expr + "/index.html");
    EXPECT_EQ(run_uri_map(s_expr.handle()), LSI_OK);
    s_expr.set_request_uri("/wp-content/uploads_expr/index.html");
    EXPECT_EQ(run_hook_at(LSI_HKPT_HTTP_AUTH, s_expr.handle()), LSI_DENY);
    EXPECT_EQ(s_expr.get_status_code(), 403);

    MockSession s_if;
    s_if.set_doc_root(root_);
    s_if.set_client_ip("10.0.0.1");
    s_if.set_request_uri("/go-if");
    s_if.set_status_code(200);
    s_if.add_existing_file(sub_if + "/index.html");
    EXPECT_EQ(run_uri_map(s_if.handle()), LSI_OK);
    s_if.set_request_uri("/wp-content/uploads_if/index.html");
    EXPECT_EQ(run_hook_at(LSI_HKPT_HTTP_AUTH, s_if.handle()), LSI_DENY);
    EXPECT_EQ(s_if.get_status_code(), 403);

    MockSession s_same_ok;
    s_same_ok.set_doc_root(root_);
    s_same_ok.set_client_ip("10.0.0.1");
    s_same_ok.set_request_uri("/wp-content/uploads_same/allowed.txt");
    s_same_ok.set_status_code(200);
    s_same_ok.add_existing_file(sub_same + "/allowed.txt");
    EXPECT_EQ(run_uri_map(s_same_ok.handle()), LSI_OK);
    EXPECT_EQ(s_same_ok.get_status_code(), 200);

    MockSession s_same;
    s_same.set_doc_root(root_);
    s_same.set_client_ip("10.0.0.1");
    s_same.set_request_uri("/wp-content/uploads_same/enter");
    s_same.set_status_code(200);
    s_same.add_existing_file(sub_same + "/index.html");
    EXPECT_EQ(run_uri_map(s_same.handle()), LSI_OK);
    s_same.set_request_uri("/wp-content/uploads_same/index.html");
    EXPECT_EQ(run_hook_at(LSI_HKPT_HTTP_AUTH, s_same.handle()), LSI_DENY);
    EXPECT_EQ(s_same.get_status_code(), 403);

    MockSession s_stale;
    s_stale.set_doc_root(root_);
    s_stale.set_client_ip("10.0.0.1");
    s_stale.set_request_uri("/wp-content/uploads_stale/");
    s_stale.set_status_code(200);
    s_stale.add_existing_file(sub_stale + "/index.html");
    EXPECT_EQ(run_uri_map(s_stale.handle()), LSI_OK);
    s_stale.set_request_uri("/wp-content/uploads_stale/index.html");
    EXPECT_EQ(run_hook_at(LSI_HKPT_HTTP_AUTH, s_stale.handle()), LSI_DENY);
    EXPECT_EQ(s_stale.get_status_code(), 403);

    MockSession s_rx_ok;
    s_rx_ok.set_doc_root(root_);
    s_rx_ok.set_client_ip("10.0.0.1");
    s_rx_ok.set_request_uri("/wp-content/uploads_rx/safe.txt");
    s_rx_ok.set_status_code(200);
    s_rx_ok.add_existing_file(sub_rx + "/safe.txt");
    EXPECT_EQ(run_uri_map(s_rx_ok.handle()), LSI_OK);
    EXPECT_EQ(s_rx_ok.get_status_code(), 200);

    MockSession s_rx;
    s_rx.set_doc_root(root_);
    s_rx.set_client_ip("10.0.0.1");
    s_rx.set_request_uri("/wp-content/uploads_rx/" + std::string(48, 'a') + "!");
    s_rx.set_status_code(200);
    EXPECT_EQ(run_uri_map(s_rx.handle()), LSI_DENY);
    EXPECT_EQ(s_rx.get_status_code(), 500);

    MockSession s_unset;
    s_unset.set_doc_root(root_);
    s_unset.set_client_ip("10.0.0.1");
    s_unset.set_request_uri("/wp-content/uploads_unset/");
    s_unset.set_status_code(200);
    s_unset.add_existing_file(sub_unset + "/index.html");
    EXPECT_EQ(run_uri_map(s_unset.handle()), LSI_OK);
    s_unset.set_request_uri("/wp-content/uploads_unset/index.html");
    EXPECT_EQ(run_hook_at(LSI_HKPT_HTTP_AUTH, s_unset.handle()), LSI_DENY);
    EXPECT_EQ(s_unset.get_status_code(), 403);

    MockSession s_ifenv;
    s_ifenv.set_doc_root(root_);
    s_ifenv.set_client_ip("10.0.0.1");
    s_ifenv.set_request_uri("/wp-content/uploads_ifenv/");
    s_ifenv.set_status_code(200);
    s_ifenv.add_existing_file(sub_ifenv + "/index.html");
    EXPECT_EQ(run_uri_map(s_ifenv.handle()), LSI_OK);
    s_ifenv.set_request_uri("/wp-content/uploads_ifenv/index.html");
    EXPECT_EQ(run_hook_at(LSI_HKPT_HTTP_AUTH, s_ifenv.handle()), LSI_DENY);
    EXPECT_EQ(s_ifenv.get_status_code(), 403);

    /* 9. Self-mutating <If "%{ENV:SELF_M} != '1'"> setting SELF_M=1 alongside Require all denied
     *    AND <If "%{ENV:LATE_DENY} == '1'"> preceding a later top-level SetEnvIf both deny (403) */
    std::string sub_self = mksub("wp-content/uploads_self");
    write_file_str(sub_self + "/doc.txt", "secret\n");
    write_file_str(sub_self + "/.htaccess", "<If \"%{ENV:SELF_M} != '1'\">\n"
                                            "    SetEnv SELF_M 1\n"
                                            "    Require all denied\n"
                                            "</If>\n");
    std::string sub_late_sei = mksub("wp-content/uploads_late_sei");
    write_file_str(sub_late_sei + "/doc.txt", "secret2\n");
    write_file_str(sub_late_sei + "/.htaccess", "<If \"%{ENV:LATE_DENY} == '1'\">\n"
                                                "    SetEnv MARK_X 1\n"
                                                "    Require all denied\n"
                                                "</If>\n"
                                                "SetEnvIf Request_URI \".*\" LATE_DENY=1\n");
    mod_htaccess_cleanup(&litehttpd_htaccess);
    ASSERT_EQ(litehttpd_htaccess.init_pf(&litehttpd_htaccess), LSI_OK);

    MockSession s_self;
    s_self.set_doc_root(root_);
    s_self.set_client_ip("10.0.0.1");
    s_self.set_request_uri("/wp-content/uploads_self/doc.txt");
    s_self.set_status_code(200);
    s_self.add_existing_file(sub_self + "/doc.txt");
    EXPECT_EQ(run_uri_map(s_self.handle()), LSI_DENY);
    EXPECT_EQ(s_self.get_status_code(), 403);

    MockSession s_late_sei;
    s_late_sei.set_doc_root(root_);
    s_late_sei.set_client_ip("10.0.0.1");
    s_late_sei.set_request_uri("/wp-content/uploads_late_sei/doc.txt");
    s_late_sei.set_status_code(200);
    s_late_sei.add_existing_file(sub_late_sei + "/doc.txt");
    EXPECT_EQ(run_uri_map(s_late_sei.handle()), LSI_DENY);
    EXPECT_EQ(s_late_sei.get_status_code(), 403);

    /* 10. Fresh URI_MAP re-entry (e.g. OLS internal redirect / ErrorDocument pass) on the same
     *     session restores prior SetEnvIf variables (including committed no-gzip) before
     *     evaluating target Require env */
    std::string sub_reentry_src = mksub("wp-content/reentry_src");
    write_file_str(sub_reentry_src + "/ok.txt", "ok\n");
    write_file_str(sub_reentry_src + "/.htaccess",
                   "SetEnvIf Request_URI \"^/wp-content/reentry_src/\" SRC_ONLY=1\n"
                   "SetEnvIf Request_URI \"^/wp-content/reentry_src/\" no-gzip=1\n");
    std::string sub_reentry_dst = mksub("wp-content/reentry_dst");
    write_file_str(sub_reentry_dst + "/err.html", "protected\n");
    write_file_str(sub_reentry_dst + "/open.html", "open\n");
    write_file_str(sub_reentry_dst + "/.htaccess", "<Files \"err.html\">\n"
                                                   "    Require env SRC_ONLY\n"
                                                   "</Files>\n");
    mod_htaccess_cleanup(&litehttpd_htaccess);
    ASSERT_EQ(litehttpd_htaccess.init_pf(&litehttpd_htaccess), LSI_OK);

    MockSession s_reentry;
    s_reentry.set_doc_root(root_);
    s_reentry.set_client_ip("10.0.0.1");
    s_reentry.set_request_uri("/wp-content/reentry_src/ok.txt");
    s_reentry.set_status_code(200);
    s_reentry.add_existing_file(sub_reentry_src + "/ok.txt");
    EXPECT_EQ(run_uri_map(s_reentry.handle()), LSI_OK);
    EXPECT_EQ(s_reentry.get_env_var("SRC_ONLY"), "1");
    /* Deferred no-gzip is NOT committed during URI_MAP (preserving external GZIP_OFF) */
    EXPECT_FALSE(s_reentry.has_env_var("no-gzip"));

    s_reentry.set_request_uri("/wp-content/reentry_dst/open.html");
    s_reentry.set_status_code(200);
    s_reentry.add_existing_file(sub_reentry_dst + "/open.html");
    EXPECT_EQ(run_uri_map(s_reentry.handle()), LSI_OK);
    EXPECT_EQ(run_hook_at(LSI_HKPT_HTTP_AUTH, s_reentry.handle()), LSI_OK);
    EXPECT_FALSE(s_reentry.has_env_var("SRC_ONLY"));
    EXPECT_FALSE(s_reentry.has_env_var("no-gzip"));

    s_reentry.set_request_uri("/wp-content/reentry_dst/err.html");
    s_reentry.set_status_code(200);
    s_reentry.add_existing_file(sub_reentry_dst + "/err.html");
    EXPECT_EQ(run_uri_map(s_reentry.handle()), LSI_DENY);
    EXPECT_EQ(s_reentry.get_status_code(), 403);

    /* 11. Oversized SetEnv verifycaptcha (>4094 bytes) fails closed (500) rather than
     *     silently skipping the late challenge gate, and no-gzip flag state rolls back */
    std::string sub_setenv_fail = mksub("wp-content/setenv_fail");
    write_file_str(sub_setenv_fail + "/ok.txt", "ok\n");
    write_file_str(sub_setenv_fail + "/.htaccess", "BotChallenge On\nBotChallengeIf \"false\"\n"
                                                   "SetEnv verifycaptcha " +
                                                       std::string(4100, 'v') + "\n");

    std::string sub_nogzip = mksub("wp-content/nogzip_pin");
    write_file_str(sub_nogzip + "/index.html", "<h1>nogzip</h1>\n");
    write_file_str(sub_nogzip + "/.htaccess", "php_flag engine off\n"
                                              "CacheEnable public /\n"
                                              "SetEnvIf Remote_Addr \".*\" no-gzip=1\n"
                                              "SetEnvIf Request_URI \"/$\" !NO-GZIP\n"
                                              "SetEnvIf Request_URI \"/$\" cache-vary=dir_only\n");

    std::string sub_nogzip_untouched = mksub("wp-content/nogzip_untouched");
    write_file_str(sub_nogzip_untouched + "/index.html", "<h1>untouched</h1>\n");
    write_file_str(sub_nogzip_untouched + "/.htaccess", "php_flag engine off\n"
                                                        "SetEnvIf Request_URI \"/$\" no-gzip=1\n");

    mod_htaccess_cleanup(&litehttpd_htaccess);
    ASSERT_EQ(litehttpd_htaccess.init_pf(&litehttpd_htaccess), LSI_OK);

    MockSession s_setenv_fail;
    s_setenv_fail.set_doc_root(root_);
    s_setenv_fail.set_client_ip("10.0.0.1");
    s_setenv_fail.set_request_uri("/wp-content/setenv_fail/ok.txt");
    s_setenv_fail.set_status_code(200);
    s_setenv_fail.add_existing_file(sub_setenv_fail + "/ok.txt");
    EXPECT_EQ(run_uri_map(s_setenv_fail.handle()), LSI_DENY);
    EXPECT_EQ(s_setenv_fail.get_status_code(), 500);

    MockSession s_nogzip;
    s_nogzip.set_doc_root(root_);
    s_nogzip.set_client_ip("10.0.0.1");
    s_nogzip.set_request_uri("/wp-content/nogzip_pin/");
    s_nogzip.set_status_code(200);
    s_nogzip.add_existing_file(sub_nogzip + "/index.html");
    EXPECT_EQ(run_uri_map(s_nogzip.handle()), LSI_OK);
    s_nogzip.set_request_uri("/wp-content/nogzip_pin/index.html");
    EXPECT_EQ(run_hook_at(LSI_HKPT_HTTP_AUTH, s_nogzip.handle()), LSI_OK);
    EXPECT_EQ(run_hook_at(LSI_HKPT_RCVD_RESP_HEADER, s_nogzip.handle()), LSI_OK);
    EXPECT_EQ(s_nogzip.get_env_var("no-gzip"), "1");
    EXPECT_FALSE(s_nogzip.has_env_var("cache-vary"));
    /* Rolled-back SetEnvIf cache-vary vetoes LSCache so stale handler state cannot poison key */
    EXPECT_EQ(s_nogzip.get_env_var("cache-control"), "no-cache");
    EXPECT_EQ(s_nogzip.get_response_header("X-LiteSpeed-Cache-Control"), "no-cache");

    /* Pre-existing external no-gzip flag stays intact across BOTH intra-URI_MAP hops
     * AND inter-URI_MAP re-entries into empty-directive directories */
    MockSession s_nogzip_pre;
    s_nogzip_pre.set_doc_root(root_);
    s_nogzip_pre.set_client_ip("10.0.0.1");
    s_nogzip_pre.set_request_uri("/wp-content/nogzip_untouched/");
    s_nogzip_pre.set_status_code(200);
    s_nogzip_pre.add_env_var("no-gzip", "external");
    s_nogzip_pre.add_existing_file(sub_nogzip_untouched + "/index.html");
    EXPECT_EQ(run_uri_map(s_nogzip_pre.handle()), LSI_OK);
    s_nogzip_pre.set_request_uri("/wp-content/nogzip_untouched/index.html");
    EXPECT_EQ(run_hook_at(LSI_HKPT_HTTP_AUTH, s_nogzip_pre.handle()), LSI_OK);
    EXPECT_EQ(s_nogzip_pre.get_env_var("no-gzip"), "external");

    std::remove((root_ + "/.htaccess").c_str());
    std::string sub_empty_dir = mksub("wp-content/reentry_empty");
    write_file_str(sub_empty_dir + "/plain.txt", "plain\n");
    mod_htaccess_cleanup(&litehttpd_htaccess);
    ASSERT_EQ(litehttpd_htaccess.init_pf(&litehttpd_htaccess), LSI_OK);

    MockSession s_reentry_empty;
    s_reentry_empty.set_doc_root(root_);
    s_reentry_empty.set_client_ip("10.0.0.1");
    s_reentry_empty.set_request_uri("/wp-content/reentry_src/ok.txt");
    s_reentry_empty.set_status_code(200);
    s_reentry_empty.add_env_var("no-gzip", "external");
    s_reentry_empty.add_existing_file(sub_reentry_src + "/ok.txt");
    EXPECT_EQ(run_uri_map(s_reentry_empty.handle()), LSI_OK);

    s_reentry_empty.set_request_uri("/wp-content/reentry_empty/plain.txt");
    s_reentry_empty.set_status_code(200);
    s_reentry_empty.add_existing_file(sub_empty_dir + "/plain.txt");
    EXPECT_EQ(run_uri_map(s_reentry_empty.handle()), LSI_OK);
    EXPECT_EQ(run_hook_at(LSI_HKPT_HTTP_AUTH, s_reentry_empty.handle()), LSI_OK);
    EXPECT_EQ(s_reentry_empty.get_env_var("no-gzip"), "external");

    /* 12. Same-directory AND cross-directory rewrites to BruteForceProtectPath count POST
     *     attempts (without double-counting) and enforce blocks on rewritten aliases */
    std::string sub_bf_same = mksub("wp-content/bf_same");
    write_file_str(sub_bf_same + "/wp-login.php", "<?php echo 'login';\n");
    write_file_str(sub_bf_same + "/.htaccess",
                   "BruteForceProtection On\n"
                   "BruteForceAllowedAttempts 1\n"
                   "BruteForceWindow 60\n"
                   "BruteForceAction block\n"
                   "BruteForceProtectPath /wp-content/bf_same/wp-login.php\n"
                   "RewriteEngine On\n"
                   "RewriteRule ^signin$ wp-login.php [L]\n");
    std::string sub_bf_src = mksub("wp-content/bf_src");
    write_file_str(sub_bf_src + "/.htaccess",
                   "RewriteEngine On\n"
                   "RewriteRule ^remote-login$ /wp-content/bf_dst/wp-login.php [L]\n");
    std::string sub_bf_dst = mksub("wp-content/bf_dst");
    write_file_str(sub_bf_dst + "/wp-login.php", "<?php echo 'login2';\n");
    write_file_str(sub_bf_dst + "/.htaccess",
                   "BruteForceProtection On\n"
                   "BruteForceAllowedAttempts 1\n"
                   "BruteForceWindow 60\n"
                   "BruteForceAction block\n"
                   "BruteForceProtectPath /wp-content/bf_dst/wp-login.php\n");
    mod_htaccess_cleanup(&litehttpd_htaccess);
    ASSERT_EQ(litehttpd_htaccess.init_pf(&litehttpd_htaccess), LSI_OK);

    /* Same-dir alias POST #1 allowed (counted once, not double-counted), POST #2 blocked (403) */
    for (int attempt = 1; attempt <= 2; ++attempt) {
        MockSession s_bf;
        s_bf.set_doc_root(root_);
        s_bf.set_client_ip("198.51.100.201");
        s_bf.set_method("POST");
        s_bf.set_request_uri("/wp-content/bf_same/signin");
        s_bf.set_status_code(200);
        s_bf.add_existing_file(sub_bf_same + "/wp-login.php");
        if (attempt == 1) {
            EXPECT_EQ(run_uri_map(s_bf.handle()), LSI_OK);
            EXPECT_EQ(s_bf.get_status_code(), 200);
        } else {
            EXPECT_EQ(run_uri_map(s_bf.handle()), LSI_DENY);
            EXPECT_EQ(s_bf.get_status_code(), 403);
        }
    }

    /* Cross-dir alias POST #1 allowed (counted once), POST #2 blocked (403) */
    for (int attempt = 1; attempt <= 2; ++attempt) {
        MockSession s_bf_x;
        s_bf_x.set_doc_root(root_);
        s_bf_x.set_client_ip("198.51.100.202");
        s_bf_x.set_method("POST");
        s_bf_x.set_request_uri("/wp-content/bf_src/remote-login");
        s_bf_x.set_status_code(200);
        s_bf_x.add_existing_file(sub_bf_dst + "/wp-login.php");
        if (attempt == 1) {
            EXPECT_EQ(run_uri_map(s_bf_x.handle()), LSI_OK);
            EXPECT_EQ(s_bf_x.get_status_code(), 200);
        } else {
            EXPECT_EQ(run_uri_map(s_bf_x.handle()), LSI_DENY);
            EXPECT_EQ(s_bf_x.get_status_code(), 403);
        }
    }

    /* 13. Cross-dir rewrite from BotChallengeExempt scope into stricter BotChallenge scope
     *     re-evaluates destination BotChallenge, AND distinct XFF brute-force bucket counts */
    std::string sub_bc_src = mksub("wp-content/bc_src");
    write_file_str(sub_bc_src + "/.htaccess",
                   "BotChallenge On\n"
                   "BotChallengeExempt \"ExemptInSrc\"\n"
                   "BruteForceProtection On\n"
                   "BruteForceAllowedAttempts 5\n"
                   "RewriteEngine On\n"
                   "RewriteRule ^enter$ /wp-content/bc_dst/page.html [L]\n"
                   "RewriteRule ^xff-login$ /wp-content/bf_xff/login.php [L]\n");
    std::string sub_bc_dst = mksub("wp-content/bc_dst");
    write_file_str(sub_bc_dst + "/page.html", "<h1>strict</h1>\n");
    write_file_str(sub_bc_dst + "/.htaccess", "BotChallenge On\n"
                                              "BotChallengeAction deny\n");
    std::string sub_bf_xff = mksub("wp-content/bf_xff");
    write_file_str(sub_bf_xff + "/login.php", "<?php echo 'xff';\n");
    write_file_str(sub_bf_xff + "/.htaccess", "BruteForceProtection On\n"
                                              "BruteForceAllowedAttempts 1\n"
                                              "BruteForceWindow 60\n"
                                              "BruteForceAction block\n"
                                              "BruteForceXForwardedFor On\n"
                                              "BruteForceTrustedProxy 10.0.0.0/8\n");
    mod_htaccess_cleanup(&litehttpd_htaccess);
    ASSERT_EQ(litehttpd_htaccess.init_pf(&litehttpd_htaccess), LSI_OK);

    MockSession s_bc_hop;
    s_bc_hop.set_doc_root(root_);
    s_bc_hop.set_client_ip("198.51.100.210");
    s_bc_hop.add_request_header("Host", "example.com");
    s_bc_hop.add_request_header("User-Agent", "ExemptInSrc/1.0");
    s_bc_hop.set_request_uri("/wp-content/bc_src/enter");
    s_bc_hop.set_status_code(200);
    s_bc_hop.add_existing_file(sub_bc_dst + "/page.html");
    EXPECT_EQ(run_uri_map(s_bc_hop.handle()), LSI_DENY);
    EXPECT_EQ(s_bc_hop.get_status_code(), 403);

    for (int attempt = 1; attempt <= 2; ++attempt) {
        MockSession s_xff;
        s_xff.set_doc_root(root_);
        s_xff.set_client_ip("10.0.0.9");
        s_xff.add_request_header("X-Forwarded-For", "203.0.113.219");
        s_xff.set_method("POST");
        s_xff.set_request_uri("/wp-content/bc_src/xff-login");
        s_xff.set_status_code(200);
        s_xff.add_request_header("User-Agent", "ExemptInSrc/1.0");
        s_xff.add_existing_file(sub_bf_xff + "/login.php");
        if (attempt == 1) {
            EXPECT_EQ(run_uri_map(s_xff.handle()), LSI_OK);
        } else {
            EXPECT_EQ(run_uri_map(s_xff.handle()), LSI_DENY);
            EXPECT_EQ(s_xff.get_status_code(), 403);
        }
    }

    /* 14. Conditional SetEnvIf Cache-Control=no-cache disables LSCache, AND cross-dir rewrite
     *     to a directory with disabled PHP index.php returns 403 BEFORE BotChallenge HTML */
    std::string sub_sei_cc = mksub("wp-content/sei_cc");
    write_file_str(sub_sei_cc + "/account.html", "<h1>acct</h1>\n");
    write_file_str(sub_sei_cc + "/.htaccess",
                   "CacheEnable public /\n"
                   "SetEnvIf Cookie \"session=\" Cache-Control=no-cache\n");
    std::string sub_php_idx = mksub("wp-content/php_idx_only");
    write_file_str(sub_php_idx + "/index.php", "<?php echo 'secret';\n");
    write_file_str(sub_php_idx + "/.htaccess", "php_flag engine off\n"
                                               "BotChallenge On\n");
    write_file_str(sub_bc_src + "/.htaccess",
                   "RewriteEngine On\n"
                   "RewriteRule ^to-php-dir$ /wp-content/php_idx_only/ [L]\n");
    mod_htaccess_cleanup(&litehttpd_htaccess);
    ASSERT_EQ(litehttpd_htaccess.init_pf(&litehttpd_htaccess), LSI_OK);

    MockSession s_sei_cc;
    s_sei_cc.set_doc_root(root_);
    s_sei_cc.set_client_ip("10.0.0.1");
    s_sei_cc.add_request_header("Cookie", "session=abc123");
    s_sei_cc.set_request_uri("/wp-content/sei_cc/account.html");
    s_sei_cc.set_status_code(200);
    s_sei_cc.add_existing_file(sub_sei_cc + "/account.html");
    EXPECT_EQ(run_uri_map(s_sei_cc.handle()), LSI_OK);
    EXPECT_EQ(run_hook_at(LSI_HKPT_RCVD_RESP_HEADER, s_sei_cc.handle()), LSI_OK);
    EXPECT_EQ(s_sei_cc.get_env_var("cache-control"), "no-cache");
    EXPECT_EQ(s_sei_cc.get_response_header("X-LiteSpeed-Cache-Control"), "no-cache");

    MockSession s_php_dir;
    s_php_dir.set_doc_root(root_);
    s_php_dir.set_client_ip("198.51.100.220");
    s_php_dir.add_request_header("Host", "example.com");
    s_php_dir.add_request_header("User-Agent", "Mozilla/5.0");
    s_php_dir.set_request_uri("/wp-content/bc_src/to-php-dir");
    s_php_dir.set_status_code(200);
    s_php_dir.add_existing_file(sub_php_idx + "/index.php");
    EXPECT_EQ(run_uri_map(s_php_dir.handle()), LSI_DENY);
    EXPECT_EQ(s_php_dir.get_status_code(), 403);
    EXPECT_EQ(s_php_dir.get_resp_body().find("__lhc="), std::string::npos);

    /* 15. Directory with php_flag engine off + static vhost index (welcome.txt) alongside an
     *     unrelated login.php is allowed (200), while a PHP vhost index selected by OLS
     *     processFileMap() is blocked (403) at LSI_HKPT_HTTP_AUTH before handler execution */
    std::string sub_mixed_idx = mksub("wp-content/mixed_vhost_idx");
    write_file_str(sub_mixed_idx + "/welcome.txt", "welcome\n");
    write_file_str(sub_mixed_idx + "/index.html", "<h1>html</h1>\n");
    write_file_str(sub_mixed_idx + "/index.php", "<?php echo 'nope';\n");
    write_file_str(sub_mixed_idx + "/.htaccess", "php_flag engine off\n");
    std::string sub_hidden_idx = mksub("wp-content/hidden_vhost_idx");
    write_file_str(sub_hidden_idx + "/.landing", "hidden-ok\n");
    write_file_str(sub_hidden_idx + "/index.php", "<?php echo 'nope';\n");
    write_file_str(sub_hidden_idx + "/.htaccess", "php_flag engine off\n");
    mod_htaccess_cleanup(&litehttpd_htaccess);
    ASSERT_EQ(litehttpd_htaccess.init_pf(&litehttpd_htaccess), LSI_OK);

    /* URI_MAP leaves trailing-slash URI intact so OLS selects welcome.txt over index.html */
    MockSession s_welcome;
    s_welcome.set_doc_root(root_);
    s_welcome.set_client_ip("10.0.0.1");
    s_welcome.set_request_uri("/wp-content/mixed_vhost_idx/");
    s_welcome.set_status_code(200);
    s_welcome.add_existing_file(sub_mixed_idx + "/welcome.txt");
    s_welcome.add_existing_file(sub_mixed_idx + "/index.html");
    s_welcome.add_existing_file(sub_mixed_idx + "/index.php");
    EXPECT_EQ(run_uri_map(s_welcome.handle()), LSI_OK);
    EXPECT_EQ(s_welcome.get_request_uri(), "/wp-content/mixed_vhost_idx/");
    s_welcome.set_request_uri("/wp-content/mixed_vhost_idx/welcome.txt");
    EXPECT_EQ(run_hook_at(LSI_HKPT_HTTP_AUTH, s_welcome.handle()), LSI_OK);
    EXPECT_EQ(s_welcome.get_status_code(), 200);

    /* When vhost indexFiles is `index.php, index.html`, OLS selects index.php -> 403 */
    MockSession s_custom_php;
    s_custom_php.set_doc_root(root_);
    s_custom_php.set_client_ip("10.0.0.1");
    s_custom_php.set_request_uri("/wp-content/mixed_vhost_idx/");
    s_custom_php.set_status_code(200);
    s_custom_php.add_existing_file(sub_mixed_idx + "/welcome.txt");
    s_custom_php.add_existing_file(sub_mixed_idx + "/index.html");
    s_custom_php.add_existing_file(sub_mixed_idx + "/index.php");
    EXPECT_EQ(run_uri_map(s_custom_php.handle()), LSI_OK);
    EXPECT_EQ(s_custom_php.get_request_uri(), "/wp-content/mixed_vhost_idx/");
    s_custom_php.set_request_uri("/wp-content/mixed_vhost_idx/index.php");
    EXPECT_EQ(run_hook_at(LSI_HKPT_HTTP_AUTH, s_custom_php.handle()), LSI_DENY);
    EXPECT_EQ(s_custom_php.get_status_code(), 403);

    /* Permitted hidden static vhost index `.landing` alongside index.php is NOT blocked at URI_MAP
     */
    MockSession s_hidden;
    s_hidden.set_doc_root(root_);
    s_hidden.set_client_ip("10.0.0.1");
    s_hidden.set_request_uri("/wp-content/hidden_vhost_idx/");
    s_hidden.set_status_code(200);
    s_hidden.add_existing_file(sub_hidden_idx + "/.landing");
    s_hidden.add_existing_file(sub_hidden_idx + "/index.php");
    EXPECT_EQ(run_uri_map(s_hidden.handle()), LSI_OK);
    s_hidden.set_request_uri("/wp-content/hidden_vhost_idx/.landing");
    EXPECT_EQ(run_hook_at(LSI_HKPT_HTTP_AUTH, s_hidden.handle()), LSI_OK);
    EXPECT_EQ(s_hidden.get_status_code(), 200);

    /* 16. Directory LSCache early veto on <Files>/<FilesMatch> ACL, no-directives
     *     /wp-content/uploads/ PHP index block, and Options -Indexes with custom vhost index */
    std::string sub_priv_cache = mksub("wp-content/priv_cache_dir");
    write_file_str(sub_priv_cache + "/index.html", "<h1>priv</h1>\n");
    write_file_str(sub_priv_cache + "/.htaccess", "CacheLookup on\n"
                                                  "<Files \"index.html\">\n"
                                                  "    Require ip 10.0.0.1\n"
                                                  "</Files>\n");
    std::string sub_custom_opt = mksub("wp-content/custom_opt_idx");
    write_file_str(sub_custom_opt + "/welcome.txt", "welcome\n");
    write_file_str(sub_custom_opt + "/.htaccess", "Options -Indexes\n");
    std::string sub_rw_custom = mksub("wp-content/rw_custom_src");
    write_file_str(sub_rw_custom + "/.htaccess",
                   "RewriteEngine On\n"
                   "RewriteRule ^enter$ /wp-content/custom_opt_idx/ [L]\n");
    mksub("wp-content/uploads");
    std::string sub_up_nodir = mksub("wp-content/uploads/2026");
    write_file_str(sub_up_nodir + "/welcome.txt", "safe\n");
    write_file_str(sub_up_nodir + "/custom.php", "<?php echo 'pwn';\n");
    std::remove((root_ + "/.htaccess").c_str());
    mod_htaccess_cleanup(&litehttpd_htaccess);
    ASSERT_EQ(litehttpd_htaccess.init_pf(&litehttpd_htaccess), LSI_OK);

    /* Early URI_MAP (-12) vetoes LSCache lookup when <Files> ACL guards the directory index */
    MockSession s_priv_early;
    s_priv_early.set_doc_root(root_);
    s_priv_early.set_client_ip("203.0.113.99");
    s_priv_early.set_request_uri("/wp-content/priv_cache_dir/");
    s_priv_early.set_status_code(200);
    s_priv_early.add_existing_file(sub_priv_cache + "/index.html");
    EXPECT_EQ(run_hook_at(LSI_HKPT_URI_MAP, s_priv_early.handle()), LSI_OK);
    EXPECT_EQ(s_priv_early.get_env_var("cache-control"), "no-cache");
    EXPECT_EQ(run_uri_map(s_priv_early.handle()), LSI_OK);
    s_priv_early.set_request_uri("/wp-content/priv_cache_dir/index.html");
    EXPECT_EQ(run_hook_at(LSI_HKPT_HTTP_AUTH, s_priv_early.handle()), LSI_DENY);
    EXPECT_EQ(s_priv_early.get_status_code(), 403);

    /* Internal rewrite to directory with Options -Indexes + custom vhost index welcome.txt:
     * allowed (200) when OLS selects welcome.txt; denied (403) if OLS leaves directory URI */
    MockSession s_rw_ok;
    s_rw_ok.set_doc_root(root_);
    s_rw_ok.set_client_ip("10.0.0.1");
    s_rw_ok.set_request_uri("/wp-content/rw_custom_src/enter");
    s_rw_ok.set_status_code(200);
    s_rw_ok.add_existing_file(sub_custom_opt + "/welcome.txt");
    EXPECT_EQ(run_uri_map(s_rw_ok.handle()), LSI_OK);
    EXPECT_EQ(s_rw_ok.get_request_uri(), "/wp-content/custom_opt_idx/");
    s_rw_ok.set_request_uri("/wp-content/custom_opt_idx/welcome.txt");
    EXPECT_EQ(run_hook_at(LSI_HKPT_HTTP_AUTH, s_rw_ok.handle()), LSI_OK);
    EXPECT_EQ(s_rw_ok.get_status_code(), 200);

    MockSession s_rw_no_match;
    s_rw_no_match.set_doc_root(root_);
    s_rw_no_match.set_client_ip("10.0.0.1");
    s_rw_no_match.set_request_uri("/wp-content/rw_custom_src/enter");
    s_rw_no_match.set_status_code(200);
    s_rw_no_match.add_existing_file(sub_custom_opt + "/welcome.txt");
    EXPECT_EQ(run_hook_at(LSI_HKPT_URI_MAP, s_rw_no_match.handle()), LSI_OK);
    /* Early URI_MAP (-12) also vetoes LSCache on unresolved Options -Indexes directory */
    EXPECT_EQ(s_rw_no_match.get_env_var("cache-control"), "no-cache");
    EXPECT_EQ(run_uri_map(s_rw_no_match.handle()), LSI_OK);
    /* OLS processFileMap() found no configured indexFiles match -> URI stays trailing-slash */
    EXPECT_EQ(run_hook_at(LSI_HKPT_HTTP_AUTH, s_rw_no_match.handle()), LSI_DENY);
    EXPECT_EQ(s_rw_no_match.get_status_code(), 403);

    /* With zero .htaccess directives anywhere, /wp-content/uploads/2026/ still blocks a
     * vhost-selected PHP index at LSI_HKPT_HTTP_AUTH (403) while allowing static welcome.txt */
    MockSession s_up_php;
    s_up_php.set_doc_root(root_);
    s_up_php.set_client_ip("10.0.0.1");
    s_up_php.set_request_uri("/wp-content/uploads/2026/");
    s_up_php.set_status_code(200);
    s_up_php.add_existing_file(sub_up_nodir + "/welcome.txt");
    s_up_php.add_existing_file(sub_up_nodir + "/custom.php");
    EXPECT_EQ(run_uri_map(s_up_php.handle()), LSI_OK);
    s_up_php.set_request_uri("/wp-content/uploads/2026/custom.php");
    EXPECT_EQ(run_hook_at(LSI_HKPT_HTTP_AUTH, s_up_php.handle()), LSI_DENY);
    EXPECT_EQ(s_up_php.get_status_code(), 403);

    /* 17. DirectoryIndex with query strings (relative & root-relative) splits URI vs QS cleanly,
     *     enforces <Files> ACL on the clean target filename, and stops on first matching
     *     DirectoryIndex line across multi-line .htaccess scopes */
    std::string sub_di_qs = mksub("wp-content/di_qs_rel");
    write_file_str(sub_di_qs + "/index.php", "<?php echo 'ok';\n");
    write_file_str(sub_di_qs + "/second.php", "<?php echo 'second';\n");
    write_file_str(sub_di_qs + "/.htaccess", "DirectoryIndex index.php?lang=en\n"
                                             "DirectoryIndex second.php?lang=fr\n"
                                             "<Files \"index.php\">\n"
                                             "    Require ip 10.0.0.1\n"
                                             "</Files>\n");
    std::string sub_di_root_src = mksub("wp-content/di_qs_root_src");
    write_file_str(sub_di_root_src + "/.htaccess",
                   "DirectoryIndex /wp-content/di_qs_rel/index.php?lang=de\n");
    mod_htaccess_cleanup(&litehttpd_htaccess);
    ASSERT_EQ(litehttpd_htaccess.init_pf(&litehttpd_htaccess), LSI_OK);

    MockSession s_di_allow;
    s_di_allow.set_doc_root(root_);
    s_di_allow.set_client_ip("10.0.0.1");
    s_di_allow.set_request_uri("/wp-content/di_qs_rel/");
    s_di_allow.set_status_code(200);
    s_di_allow.add_existing_file(sub_di_qs + "/index.php");
    s_di_allow.add_existing_file(sub_di_qs + "/second.php");
    EXPECT_EQ(run_uri_map(s_di_allow.handle()), LSI_OK);
    EXPECT_EQ(s_di_allow.get_request_uri(), "/wp-content/di_qs_rel/index.php");
    EXPECT_EQ(s_di_allow.get_query_string(), "lang=en");

    MockSession s_di_deny;
    s_di_deny.set_doc_root(root_);
    s_di_deny.set_client_ip("203.0.113.55");
    s_di_deny.set_request_uri("/wp-content/di_qs_rel/");
    s_di_deny.set_status_code(200);
    s_di_deny.add_existing_file(sub_di_qs + "/index.php");
    s_di_deny.add_existing_file(sub_di_qs + "/second.php");
    EXPECT_EQ(run_uri_map(s_di_deny.handle()), LSI_DENY);
    EXPECT_EQ(s_di_deny.get_status_code(), 403);

    MockSession s_di_root_allow;
    s_di_root_allow.set_doc_root(root_);
    s_di_root_allow.set_client_ip("10.0.0.1");
    s_di_root_allow.set_request_uri("/wp-content/di_qs_root_src/");
    s_di_root_allow.set_status_code(200);
    s_di_root_allow.add_existing_file(sub_di_qs + "/index.php");
    EXPECT_EQ(run_uri_map(s_di_root_allow.handle()), LSI_OK);
    EXPECT_EQ(s_di_root_allow.get_request_uri(), "/wp-content/di_qs_rel/index.php");
    EXPECT_EQ(s_di_root_allow.get_query_string(), "lang=de");

    /* 18. Vhost subdirectory indexFiles (e.g. `private/index.html`) vetoes early LSCache on parent
     *     directory, walks `private/.htaccess` in LSI_HKPT_HTTP_AUTH even when parent `.htaccess`
     *     cached directives, and fails closed (500) if target directory construction fails */
    std::string sub_vh_parent = mksub("wp-content/vhost_sub_parent");
    std::string sub_vh_priv = mksub("wp-content/vhost_sub_parent/private");
    write_file_str(sub_vh_parent + "/.htaccess", "CacheLookup on\n"
                                                 "Header set X-Parent-Scope \"1\"\n");
    write_file_str(sub_vh_priv + "/index.html", "<h1>secret</h1>\n");
    write_file_str(sub_vh_priv + "/.htaccess", "Require ip 10.0.0.1\n"
                                               "Header set X-Subdir-Scope \"1\"\n");
    mod_htaccess_cleanup(&litehttpd_htaccess);
    ASSERT_EQ(litehttpd_htaccess.init_pf(&litehttpd_htaccess), LSI_OK);

    /* Unauthorized client: early URI_MAP vetoes LSCache, HTTP_AUTH enforces private/.htaccess 403
     */
    MockSession s_vh_sub_deny;
    s_vh_sub_deny.set_doc_root(root_);
    s_vh_sub_deny.set_client_ip("203.0.113.77");
    s_vh_sub_deny.set_request_uri("/wp-content/vhost_sub_parent/");
    s_vh_sub_deny.set_status_code(200);
    s_vh_sub_deny.add_existing_file(sub_vh_priv + "/index.html");
    EXPECT_EQ(run_hook_at(LSI_HKPT_URI_MAP, s_vh_sub_deny.handle()), LSI_OK);
    EXPECT_EQ(s_vh_sub_deny.get_env_var("modcache"), "0");
    EXPECT_EQ(s_vh_sub_deny.get_env_var("cache-control"), "no-cache");
    EXPECT_EQ(run_uri_map(s_vh_sub_deny.handle()), LSI_OK);
    s_vh_sub_deny.set_request_uri("/wp-content/vhost_sub_parent/private/index.html");
    EXPECT_EQ(run_hook_at(LSI_HKPT_HTTP_AUTH, s_vh_sub_deny.handle()), LSI_DENY);
    EXPECT_EQ(s_vh_sub_deny.get_status_code(), 403);

    /* Authorized client: allowed (200) and response headers from private/.htaccess are stored */
    MockSession s_vh_sub_allow;
    s_vh_sub_allow.set_doc_root(root_);
    s_vh_sub_allow.set_client_ip("10.0.0.1");
    s_vh_sub_allow.set_request_uri("/wp-content/vhost_sub_parent/");
    s_vh_sub_allow.set_status_code(200);
    s_vh_sub_allow.add_existing_file(sub_vh_priv + "/index.html");
    EXPECT_EQ(run_uri_map(s_vh_sub_allow.handle()), LSI_OK);
    s_vh_sub_allow.set_request_uri("/wp-content/vhost_sub_parent/private/index.html");
    EXPECT_EQ(run_hook_at(LSI_HKPT_HTTP_AUTH, s_vh_sub_allow.handle()), LSI_OK);
    EXPECT_EQ(run_hook_at(LSI_HKPT_SEND_RESP_HEADER, s_vh_sub_allow.handle()), LSI_OK);
    EXPECT_EQ(s_vh_sub_allow.get_response_header("X-Subdir-Scope"), "1");

    /* Fail-closed (500) in HTTP_AUTH if target directory resolution fails (e.g. missing doc_root)
     */
    MockSession s_vh_failclosed;
    s_vh_failclosed.set_doc_root(root_);
    s_vh_failclosed.set_client_ip("203.0.113.77");
    s_vh_failclosed.set_request_uri("/wp-content/vhost_sub_parent/");
    s_vh_failclosed.set_status_code(200);
    EXPECT_EQ(run_uri_map(s_vh_failclosed.handle()), LSI_OK);
    s_vh_failclosed.set_doc_root("");
    s_vh_failclosed.set_request_uri("/wp-content/vhost_sub_parent/private/index.html");
    EXPECT_EQ(run_hook_at(LSI_HKPT_HTTP_AUTH, s_vh_failclosed.handle()), LSI_DENY);
    EXPECT_EQ(s_vh_failclosed.get_status_code(), 500);

    /* 19. Early target_dir failure vetoes LSCache before returning, and rejected/missing
     *     `php_value auto_prepend_file` terminates fail-closed with HTTP 500 */
    MockSession s_early_bad_tdir;
    s_early_bad_tdir.set_doc_root(root_);
    s_early_bad_tdir.set_client_ip("203.0.113.77");
    s_early_bad_tdir.set_request_uri("/../escape/");
    s_early_bad_tdir.set_status_code(200);
    EXPECT_EQ(run_hook_at(LSI_HKPT_URI_MAP, s_early_bad_tdir.handle()), LSI_OK);
    EXPECT_EQ(s_early_bad_tdir.get_env_var("modcache"), "0");
    EXPECT_EQ(s_early_bad_tdir.get_env_var("cache-control"), "no-cache");

    std::string sub_bad_waf = mksub("wp-content/bad_waf_prepend");
    write_file_str(sub_bad_waf + "/index.php", "<?php echo 'bypassed';\n");
    write_file_str(sub_bad_waf + "/.htaccess",
                   "php_value auto_prepend_file '" + sub_bad_waf + "/missing-waf.php'\n");
    mod_htaccess_cleanup(&litehttpd_htaccess);
    ASSERT_EQ(litehttpd_htaccess.init_pf(&litehttpd_htaccess), LSI_OK);

    MockSession s_bad_waf;
    s_bad_waf.set_doc_root(root_);
    s_bad_waf.set_client_ip("10.0.0.1");
    s_bad_waf.set_request_uri("/wp-content/bad_waf_prepend/index.php");
    s_bad_waf.set_status_code(200);
    s_bad_waf.add_existing_file(sub_bad_waf + "/index.php");
    EXPECT_EQ(run_uri_map(s_bad_waf.handle()), LSI_DENY);
    EXPECT_EQ(s_bad_waf.get_status_code(), 500);

    /* 20. Static ErrorDocument 404 with query string (`/errors/not-found.html?source=shop`)
     *     strips query before reading confined static HTML on both direct and rewritten misses */
    std::string sub_ed_qs = mksub("wp-content/ed_static_qs");
    write_file_str(sub_ed_qs + "/not-found.html", "<h1>Custom 404 Static</h1>\n");
    write_file_str(sub_ed_qs + "/.htaccess",
                   "RewriteEngine On\n"
                   "RewriteRule ^gone-route$ /wp-content/ed_static_qs/missing-target.html [L]\n"
                   "ErrorDocument 404 /wp-content/ed_static_qs/not-found.html?source=shop\n");
    mod_htaccess_cleanup(&litehttpd_htaccess);
    ASSERT_EQ(litehttpd_htaccess.init_pf(&litehttpd_htaccess), LSI_OK);

    MockSession s_ed_rw;
    s_ed_rw.set_doc_root(root_);
    s_ed_rw.set_client_ip("10.0.0.1");
    s_ed_rw.set_request_uri("/wp-content/ed_static_qs/gone-route");
    s_ed_rw.set_status_code(200);
    EXPECT_EQ(run_uri_map(s_ed_rw.handle()), LSI_DENY);
    EXPECT_EQ(s_ed_rw.get_status_code(), 404);
    EXPECT_NE(s_ed_rw.get_resp_body().find("Custom 404 Static"), std::string::npos);

    /* 21. Subdirectory vhost indexFiles evaluates non-ACL <If> AFTER newly entered subdirectory's
     *     RequestHeader directives, and 10+ multi-header (>4 KiB) or failed-read Cache-Control
     *     responses fail closed against shared LSCache without stripping upstream Cache-Control */
    std::string sub_vh_if_parent = mksub("wp-content/vhost_sub_if");
    std::string sub_vh_if_priv = mksub("wp-content/vhost_sub_if/private");
    write_file_str(sub_vh_if_parent + "/.htaccess", "Header set X-If-Parent \"1\"\n");
    write_file_str(sub_vh_if_priv + "/index.php", "<?php echo 'ok';\n");
    write_file_str(sub_vh_if_priv + "/waf.php", "<?php /* waf */\n");
    write_file_str(sub_vh_if_priv + "/.htaccess", "RequestHeader set X-Gate \"yes\"\n"
                                                  "<If \"%{HTTP:X-Gate} == 'yes'\">\n"
                                                  "    php_value auto_prepend_file '" +
                                                      sub_vh_if_priv +
                                                      "/waf.php'\n"
                                                      "</If>\n");

    std::string sub_multi_cc = mksub("wp-content/multi_cc_pub");
    write_file_str(sub_multi_cc + "/page.html", "<h1>multi-cc</h1>\n");
    write_file_str(sub_multi_cc + "/.htaccess", "CacheEnable public /\n");

    mod_htaccess_cleanup(&litehttpd_htaccess);
    ASSERT_EQ(litehttpd_htaccess.init_pf(&litehttpd_htaccess), LSI_OK);

    MockSession s_vh_if_ok;
    s_vh_if_ok.set_doc_root(root_);
    s_vh_if_ok.set_client_ip("10.0.0.1");
    s_vh_if_ok.set_request_uri("/wp-content/vhost_sub_if/");
    s_vh_if_ok.set_status_code(200);
    s_vh_if_ok.add_existing_file(sub_vh_if_priv + "/index.php");
    EXPECT_EQ(run_uri_map(s_vh_if_ok.handle()), LSI_OK);
    s_vh_if_ok.set_request_uri("/wp-content/vhost_sub_if/private/index.php");
    EXPECT_EQ(run_hook_at(LSI_HKPT_HTTP_AUTH, s_vh_if_ok.handle()), LSI_OK);
    ASSERT_FALSE(s_vh_if_ok.get_php_ini_records().empty());
    EXPECT_EQ(s_vh_if_ok.get_php_ini_records().back().name, "auto_prepend_file");
    EXPECT_NE(s_vh_if_ok.get_php_ini_records().back().value.find("waf.php"), std::string::npos);

    write_file_str(sub_vh_if_priv + "/.htaccess", "RequestHeader set X-Gate \"yes\"\n"
                                                  "<If \"%{HTTP:X-Gate} == 'yes'\">\n"
                                                  "    php_value auto_prepend_file '" +
                                                      sub_vh_if_priv +
                                                      "/missing-waf.php'\n"
                                                      "</If>\n");
    mod_htaccess_cleanup(&litehttpd_htaccess);
    ASSERT_EQ(litehttpd_htaccess.init_pf(&litehttpd_htaccess), LSI_OK);

    MockSession s_vh_if_fail;
    s_vh_if_fail.set_doc_root(root_);
    s_vh_if_fail.set_client_ip("10.0.0.1");
    s_vh_if_fail.set_request_uri("/wp-content/vhost_sub_if/");
    s_vh_if_fail.set_status_code(200);
    s_vh_if_fail.add_existing_file(sub_vh_if_priv + "/index.php");
    EXPECT_EQ(run_uri_map(s_vh_if_fail.handle()), LSI_OK);
    s_vh_if_fail.set_request_uri("/wp-content/vhost_sub_if/private/index.php");
    EXPECT_EQ(run_hook_at(LSI_HKPT_HTTP_AUTH, s_vh_if_fail.handle()), LSI_DENY);
    EXPECT_EQ(s_vh_if_fail.get_status_code(), 500);

    MockSession s_cc10;
    s_cc10.set_doc_root(root_);
    s_cc10.set_client_ip("10.0.0.1");
    s_cc10.set_method("GET");
    s_cc10.set_request_uri("/wp-content/multi_cc_pub/page.html");
    s_cc10.set_status_code(200);
    s_cc10.add_existing_file(sub_multi_cc + "/page.html");
    for (int i = 0; i < 9; ++i) {
        s_cc10.add_response_header("Cache-Control",
                                   "ext" + std::to_string(i) + "=" + std::string(520, 'a'));
    }
    s_cc10.add_response_header("Cache-Control", "private, no-store");
    EXPECT_EQ(run_uri_map(s_cc10.handle()), LSI_OK);
    EXPECT_EQ(run_hook_at(LSI_HKPT_RCVD_RESP_HEADER, s_cc10.handle()), LSI_OK);
    EXPECT_EQ(s_cc10.get_response_header("X-LiteSpeed-Cache-Control"), "no-cache");
    EXPECT_EQ(s_cc10.get_env_var("modcache"), "0");
    EXPECT_NE(s_cc10.get_response_header("Cache-Control").find("private, no-store"),
              std::string::npos);

    MockSession s_cc_err;
    s_cc_err.set_doc_root(root_);
    s_cc_err.set_client_ip("10.0.0.1");
    s_cc_err.set_method("GET");
    s_cc_err.set_request_uri("/wp-content/multi_cc_pub/page.html");
    s_cc_err.set_status_code(200);
    s_cc_err.add_existing_file(sub_multi_cc + "/page.html");
    s_cc_err.add_response_header("Cache-Control", "private, max-age=0");
    EXPECT_EQ(run_uri_map(s_cc_err.handle()), LSI_OK);
    s_cc_err.set_fail_resp_header_read(true);
    EXPECT_EQ(run_hook_at(LSI_HKPT_RCVD_RESP_HEADER, s_cc_err.handle()), LSI_OK);
    s_cc_err.set_fail_resp_header_read(false);
    EXPECT_EQ(s_cc_err.get_response_header("X-LiteSpeed-Cache-Control"), "no-cache");
    EXPECT_EQ(s_cc_err.get_env_var("modcache"), "0");
    EXPECT_EQ(s_cc_err.get_response_header("Cache-Control"), "private, max-age=0");

    /* Qualified `Cache-Control: max-age=60, private="X-User-Token"` vetoes CacheEnable public,
     * AND failed LSCache veto header writes fail closed (LSI_ERROR + 500) before mod_cache */
    MockSession s_qual_priv;
    s_qual_priv.set_doc_root(root_);
    s_qual_priv.set_client_ip("10.0.0.1");
    s_qual_priv.set_method("GET");
    s_qual_priv.set_request_uri("/wp-content/multi_cc_pub/page.html");
    s_qual_priv.set_status_code(200);
    s_qual_priv.add_existing_file(sub_multi_cc + "/page.html");
    s_qual_priv.add_response_header("Cache-Control", "max-age=60, private=\"X-User-Token\"");
    EXPECT_EQ(run_uri_map(s_qual_priv.handle()), LSI_OK);
    EXPECT_EQ(run_hook_at(LSI_HKPT_RCVD_RESP_HEADER, s_qual_priv.handle()), LSI_OK);
    EXPECT_EQ(s_qual_priv.get_response_header("X-LiteSpeed-Cache-Control"), "no-cache");
    EXPECT_EQ(s_qual_priv.get_env_var("modcache"), "0");

    MockSession s_veto_write_fail;
    s_veto_write_fail.set_doc_root(root_);
    s_veto_write_fail.set_client_ip("10.0.0.1");
    s_veto_write_fail.set_method("GET");
    s_veto_write_fail.set_request_uri("/wp-content/multi_cc_pub/page.html");
    s_veto_write_fail.set_status_code(200);
    s_veto_write_fail.add_existing_file(sub_multi_cc + "/page.html");
    s_veto_write_fail.add_response_header("Cache-Control", "private, no-store");
    EXPECT_EQ(run_uri_map(s_veto_write_fail.handle()), LSI_OK);
    s_veto_write_fail.set_fail_resp_header_write(true);
    EXPECT_EQ(run_hook_at(LSI_HKPT_RCVD_RESP_HEADER, s_veto_write_fail.handle()), LSI_ERROR);
    EXPECT_EQ(s_veto_write_fail.get_status_code(), 500);

    /* Escaped quote (`foo="abc\" xyz ", private`) and unclosed quote (`foo="unclosed`) both
     * veto shared LSCache in RCVD_RESP_HEADER */
    for (const char *cc_val : {"foo=\"abc\\\" xyz \", private", "foo=\"unclosed, max-age=60"}) {
        MockSession s_q;
        s_q.set_doc_root(root_);
        s_q.set_client_ip("10.0.0.1");
        s_q.set_method("GET");
        s_q.set_request_uri("/wp-content/multi_cc_pub/page.html");
        s_q.set_status_code(200);
        s_q.add_existing_file(sub_multi_cc + "/page.html");
        s_q.add_response_header("Cache-Control", cc_val);
        EXPECT_EQ(run_uri_map(s_q.handle()), LSI_OK);
        EXPECT_EQ(run_hook_at(LSI_HKPT_RCVD_RESP_HEADER, s_q.handle()), LSI_OK);
        EXPECT_EQ(s_q.get_response_header("X-LiteSpeed-Cache-Control"), "no-cache");
        EXPECT_EQ(s_q.get_env_var("modcache"), "0");
    }

    /* Backtracking-heavy negated RewriteCond guarding [F] fails closed (500) on PCRE2 match_limit
     * rather than bypassing [F] */
    std::string sub_rw_redos = mksub("wp-content/rw_redos_guard");
    write_file_str(sub_rw_redos + "/secret.txt", "top-secret\n");
    write_file_str(sub_rw_redos + "/.htaccess", "RewriteEngine On\n"
                                                "RewriteCond %{HTTP_USER_AGENT} !^(a+)+b\n"
                                                "RewriteRule ^ - [F]\n");
    mod_htaccess_cleanup(&litehttpd_htaccess);
    ASSERT_EQ(litehttpd_htaccess.init_pf(&litehttpd_htaccess), LSI_OK);

    MockSession s_redos_rw;
    s_redos_rw.set_doc_root(root_);
    s_redos_rw.set_client_ip("10.0.0.1");
    s_redos_rw.set_method("GET");
    s_redos_rw.add_request_header("User-Agent", std::string(48, 'a') + "cb");
    s_redos_rw.set_request_uri("/wp-content/rw_redos_guard/secret.txt");
    s_redos_rw.set_status_code(200);
    s_redos_rw.add_existing_file(sub_rw_redos + "/secret.txt");
    /* Also exercises on_uri_map_early (-12) dry-run cleanup path under ASan/UBSan */
    EXPECT_EQ(run_hook_at(LSI_HKPT_URI_MAP, s_redos_rw.handle()), LSI_OK);
    EXPECT_EQ(s_redos_rw.get_env_var("modcache"), "0");
    EXPECT_EQ(run_uri_map(s_redos_rw.handle()), LSI_DENY);
    EXPECT_EQ(s_redos_rw.get_status_code(), 500);

    /* Apache 2.4 mod_setenvif parity: BOTH `SetEnvIf ... FLAG=` (empty RHS) and omitted
     * `SetEnvIf ... FLAG` assign `"1"`, so `<RequireNone> Require env FLAG </RequireNone>`
     * denies matching requests; cross-directory internal rewrites into a destination with
     * `RewriteRule ... - [F]` veto early LSCache (`modcache=0`); `<If "%{SCRIPT_FILENAME} ...">`
     * strips PATH_INFO and resolves mapped contexts; and 300 ordinary files (0 subdirs) do NOT
     * trip descendant-htaccess early cache veto */
    std::string sub_sei_empty = mksub("wp-content/sei_empty_rhs");
    write_file_str(sub_sei_empty + "/doc.txt", "doc\n");
    write_file_str(sub_sei_empty + "/.htaccess", "SetEnvIf Request_URI \"^/\" FLAG=\n"
                                                 "<RequireAll>\n"
                                                 "    Require all granted\n"
                                                 "    <RequireNone>\n"
                                                 "        Require env FLAG\n"
                                                 "    </RequireNone>\n"
                                                 "</RequireAll>\n");
    std::string sub_sei_omitted = mksub("wp-content/sei_omitted_val");
    write_file_str(sub_sei_omitted + "/doc.txt", "doc\n");
    write_file_str(sub_sei_omitted + "/.htaccess", "SetEnvIf Request_URI \"^/\" FLAG\n"
                                                   "Require env FLAG\n");
    std::string sub_rw_src = mksub("wp-content/rw_alias_src");
    std::string sub_rw_priv = mksub("wp-content/rw_alias_priv");
    write_file_str(sub_rw_priv + "/secret.txt", "secret\n");
    write_file_str(sub_rw_src + "/.htaccess",
                   "RewriteEngine On\n"
                   "RewriteRule ^go$ /wp-content/rw_alias_priv/secret.txt [L]\n");
    write_file_str(sub_rw_priv + "/.htaccess", "RewriteEngine On\n"
                                               "RewriteRule ^secret\\.txt$ - [F]\n");
    std::string sub_sf_guard = mksub("wp-content/sf_guard");
    write_file_str(sub_sf_guard + "/admin.php", "<?php\n");
    write_file_str(sub_sf_guard + "/.htaccess", "<If \"%{SCRIPT_FILENAME} =~ m#/admin\\.php$#\">\n"
                                                "    Require all denied\n"
                                                "</If>\n");
    std::string sub_sf_alias = mksub("wp-content/sf_alias_real");
    write_file_str(sub_sf_alias + "/admin.php", "<?php\n");
    std::string sub_sf_alias_uri = mksub("alias_sf");
    write_file_str(sub_sf_alias_uri + "/.htaccess", "<If \"%{SCRIPT_FILENAME} == '" + sub_sf_alias +
                                                        "/admin.php'\">\n"
                                                        "    Require all denied\n"
                                                        "</If>\n");
    std::string sub_many_files = mksub("assets_300_files");
    write_file_str(sub_many_files + "/index.html", "<h1>index</h1>\n");
    for (int i = 0; i < 300; ++i)
        write_file_str(sub_many_files + "/f" + std::to_string(i) + ".txt", "x");
    std::remove((root_ + "/.htaccess").c_str());
    mod_htaccess_cleanup(&litehttpd_htaccess);
    ASSERT_EQ(litehttpd_htaccess.init_pf(&litehttpd_htaccess), LSI_OK);

    MockSession s_sei_emp;
    s_sei_emp.set_doc_root(root_);
    s_sei_emp.set_client_ip("10.0.0.1");
    s_sei_emp.set_request_uri("/wp-content/sei_empty_rhs/doc.txt");
    s_sei_emp.set_status_code(200);
    s_sei_emp.add_existing_file(sub_sei_empty + "/doc.txt");
    EXPECT_EQ(run_uri_map(s_sei_emp.handle()), LSI_DENY);
    EXPECT_EQ(s_sei_emp.get_status_code(), 403);
    EXPECT_EQ(s_sei_emp.get_env_var("FLAG"), "1");

    MockSession s_sei_om;
    s_sei_om.set_doc_root(root_);
    s_sei_om.set_client_ip("10.0.0.1");
    s_sei_om.set_request_uri("/wp-content/sei_omitted_val/doc.txt");
    s_sei_om.set_status_code(200);
    s_sei_om.add_existing_file(sub_sei_omitted + "/doc.txt");
    EXPECT_EQ(run_uri_map(s_sei_om.handle()), LSI_OK);
    EXPECT_EQ(s_sei_om.get_env_var("FLAG"), "1");

    MockSession s_rw_dest_f;
    s_rw_dest_f.set_doc_root(root_);
    s_rw_dest_f.set_client_ip("10.0.0.1");
    s_rw_dest_f.set_method("GET");
    s_rw_dest_f.set_request_uri("/wp-content/rw_alias_src/go");
    s_rw_dest_f.set_status_code(200);
    s_rw_dest_f.add_existing_file(sub_rw_priv + "/secret.txt");
    EXPECT_EQ(run_hook_at(LSI_HKPT_URI_MAP, s_rw_dest_f.handle()), LSI_OK);
    EXPECT_EQ(s_rw_dest_f.get_env_var("modcache"), "0");
    EXPECT_EQ(run_uri_map(s_rw_dest_f.handle()), LSI_DENY);
    EXPECT_EQ(s_rw_dest_f.get_status_code(), 403);

    MockSession s_sf_pi;
    s_sf_pi.set_doc_root(root_);
    s_sf_pi.set_client_ip("10.0.0.1");
    s_sf_pi.set_suffix_mime("php", "application/x-httpd-php");
    s_sf_pi.set_request_uri("/wp-content/sf_guard/admin.php/extra");
    s_sf_pi.set_status_code(200);
    EXPECT_EQ(run_uri_map(s_sf_pi.handle()), LSI_DENY);
    EXPECT_EQ(s_sf_pi.get_status_code(), 403);
    {
        /* REQUEST_FILENAME retains PATH_INFO so `-f %{REQUEST_FILENAME}` stays false on /extra */
        expr_node_t *rf_f = expr_parse("-f %{REQUEST_FILENAME}");
        ASSERT_NE(rf_f, nullptr);
        EXPECT_EQ(expr_eval(s_sf_pi.handle(), rf_f), 0);
        expr_free(rf_f);
    }

    MockSession s_sf_map;
    s_sf_map.set_doc_root(root_);
    s_sf_map.set_client_ip("10.0.0.1");
    s_sf_map.set_suffix_mime("php", "application/x-httpd-php");
    s_sf_map.set_mapped_context("/alias_sf/", sub_sf_alias + "/");
    s_sf_map.set_request_uri("/alias_sf/admin.php/extra");
    s_sf_map.set_status_code(200);
    EXPECT_EQ(run_uri_map(s_sf_map.handle()), LSI_DENY);
    EXPECT_EQ(s_sf_map.get_status_code(), 403);

    MockSession s_many_dir;
    s_many_dir.set_doc_root(root_);
    s_many_dir.set_client_ip("10.0.0.1");
    s_many_dir.set_method("GET");
    s_many_dir.set_request_uri("/assets_300_files/");
    s_many_dir.set_status_code(200);
    s_many_dir.add_existing_file(sub_many_files + "/index.html");
    EXPECT_EQ(run_hook_at(LSI_HKPT_URI_MAP, s_many_dir.handle()), LSI_OK);
    EXPECT_FALSE(s_many_dir.has_env_var("modcache"));
    EXPECT_FALSE(s_many_dir.has_env_var("cache-control"));

    /* 1. <If> regex PCRE resource-limit error fails closed (500 + early modcache=0) instead of
     *    skipping Require all denied;
     * 2. Multi-assignment SetEnvIf sets all variables on one line (Apache 2.4 parity);
     * 3. SetEnvIf $1 capture substitution populates the matched group value. */
    std::string sub_if_redos = mksub("wp-content/if_redos_guard");
    write_file_str(sub_if_redos + "/secret.txt", "secret\n");
    write_file_str(sub_if_redos + "/.htaccess", "<If \"%{HTTP_USER_AGENT} =~ /^(a+)+b$|^a+c$/\">\n"
                                                "    Require all denied\n"
                                                "</If>\n");
    std::string sub_sei_multi = mksub("wp-content/sei_multi");
    write_file_str(sub_sei_multi + "/doc.txt", "doc\n");
    write_file_str(sub_sei_multi + "/.htaccess", "SetEnvIf User-Agent ^Bad FIRST=1 BLOCKED=1\n"
                                                 "<RequireAll>\n"
                                                 "    Require all granted\n"
                                                 "    Require not env BLOCKED\n"
                                                 "</RequireAll>\n");
    std::string sub_sei_cap = mksub("wp-content/sei_capture");
    write_file_str(sub_sei_cap + "/doc.txt", "doc\n");
    write_file_str(sub_sei_cap + "/.htaccess", "SetEnvIf X-Role \"^(admin)$\" ROLE=$1\n"
                                               "<If \"%{ENV:ROLE} == 'admin'\">\n"
                                               "    Require all denied\n"
                                               "</If>\n");
    mod_htaccess_cleanup(&litehttpd_htaccess);
    ASSERT_EQ(litehttpd_htaccess.init_pf(&litehttpd_htaccess), LSI_OK);

    MockSession s_if_lim;
    s_if_lim.set_doc_root(root_);
    s_if_lim.set_client_ip("10.0.0.1");
    s_if_lim.set_method("GET");
    s_if_lim.add_request_header("User-Agent", std::string(20, 'a') + "c");
    s_if_lim.set_request_uri("/wp-content/if_redos_guard/secret.txt");
    s_if_lim.set_status_code(200);
    s_if_lim.add_existing_file(sub_if_redos + "/secret.txt");
    EXPECT_EQ(run_hook_at(LSI_HKPT_URI_MAP, s_if_lim.handle()), LSI_OK);
    EXPECT_EQ(s_if_lim.get_env_var("modcache"), "0");
    EXPECT_EQ(run_uri_map(s_if_lim.handle()), LSI_DENY);
    EXPECT_EQ(s_if_lim.get_status_code(), 500);

    MockSession s_sei_m;
    s_sei_m.set_doc_root(root_);
    s_sei_m.set_client_ip("10.0.0.1");
    s_sei_m.add_request_header("User-Agent", "BadBot");
    s_sei_m.set_request_uri("/wp-content/sei_multi/doc.txt");
    s_sei_m.set_status_code(200);
    s_sei_m.add_existing_file(sub_sei_multi + "/doc.txt");
    EXPECT_EQ(run_uri_map(s_sei_m.handle()), LSI_DENY);
    EXPECT_EQ(s_sei_m.get_status_code(), 403);
    EXPECT_EQ(s_sei_m.get_env_var("FIRST"), "1");
    EXPECT_EQ(s_sei_m.get_env_var("BLOCKED"), "1");

    MockSession s_sei_c;
    s_sei_c.set_doc_root(root_);
    s_sei_c.set_client_ip("10.0.0.1");
    s_sei_c.add_request_header("X-Role", "admin");
    s_sei_c.set_request_uri("/wp-content/sei_capture/doc.txt");
    s_sei_c.set_status_code(200);
    s_sei_c.add_existing_file(sub_sei_cap + "/doc.txt");
    EXPECT_EQ(run_uri_map(s_sei_c.handle()), LSI_DENY);
    EXPECT_EQ(s_sei_c.get_status_code(), 403);
    EXPECT_EQ(s_sei_c.get_env_var("ROLE"), "admin");

    /* Pi Flash v39 verified security fixes:
     * 1. <Files>/<FilesMatch> nested inside <If> enforces ACL (no fail-open bypass);
     * 2. Overlong %{QUERY_STRING} (>8192 bytes) fails closed (500) instead of truncating !~;
     * 3. SetEnv REQUEST_SCHEME https is blacklisted so HTTP requests stay "http";
     * 4. Valid filenames containing '..' (a..b.php) still resolve REQUEST_FILENAME while
     *    traversal segments (/../) remain blocked. */
    std::string sub_if_files = mksub("wp-content/if_files_acl");
    write_file_str(sub_if_files + "/secret.txt", "top-secret\n");
    write_file_str(sub_if_files + "/public.txt", "ok\n");
    write_file_str(sub_if_files + "/.htaccess",
                   "<If \"%{REQUEST_URI} =~ m#^/wp-content/if_files_acl/#\">\n"
                   "    <Files \"secret.txt\">\n"
                   "        Require all denied\n"
                   "    </Files>\n"
                   "</If>\n");
    std::string sub_qs_ovf = mksub("wp-content/qs_overflow_guard");
    write_file_str(sub_qs_ovf + "/doc.txt", "ok\n");
    write_file_str(sub_qs_ovf + "/.htaccess", "<If \"%{QUERY_STRING} !~ /union_select/i\">\n"
                                              "    Require all granted\n"
                                              "</If>\n"
                                              "<Else>\n"
                                              "    Require all denied\n"
                                              "</Else>\n");
    std::string sub_scheme = mksub("wp-content/scheme_guard");
    write_file_str(sub_scheme + "/doc.txt", "ok\n");
    write_file_str(sub_scheme + "/.htaccess", "SetEnv REQUEST_SCHEME https\n"
                                              "<If \"%{REQUEST_SCHEME} != 'https'\">\n"
                                              "    Require all denied\n"
                                              "</If>\n");
    mod_htaccess_cleanup(&litehttpd_htaccess);
    ASSERT_EQ(litehttpd_htaccess.init_pf(&litehttpd_htaccess), LSI_OK);

    MockSession s_if_f_deny;
    s_if_f_deny.set_doc_root(root_);
    s_if_f_deny.set_client_ip("10.0.0.1");
    s_if_f_deny.set_request_uri("/wp-content/if_files_acl/secret.txt");
    s_if_f_deny.set_status_code(200);
    s_if_f_deny.add_existing_file(sub_if_files + "/secret.txt");
    EXPECT_EQ(run_uri_map(s_if_f_deny.handle()), LSI_DENY);
    EXPECT_EQ(s_if_f_deny.get_status_code(), 403);

    MockSession s_if_f_ok;
    s_if_f_ok.set_doc_root(root_);
    s_if_f_ok.set_client_ip("10.0.0.1");
    s_if_f_ok.set_request_uri("/wp-content/if_files_acl/public.txt");
    s_if_f_ok.set_status_code(200);
    s_if_f_ok.add_existing_file(sub_if_files + "/public.txt");
    EXPECT_EQ(run_uri_map(s_if_f_ok.handle()), LSI_OK);

    MockSession s_qs_ovf;
    s_qs_ovf.set_doc_root(root_);
    s_qs_ovf.set_client_ip("10.0.0.1");
    s_qs_ovf.set_request_uri("/wp-content/qs_overflow_guard/doc.txt");
    s_qs_ovf.set_query_string(std::string(9000, 'x') + "union_select");
    s_qs_ovf.set_status_code(200);
    s_qs_ovf.add_existing_file(sub_qs_ovf + "/doc.txt");
    EXPECT_EQ(run_uri_map(s_qs_ovf.handle()), LSI_DENY);
    EXPECT_EQ(s_qs_ovf.get_status_code(), 500);

    MockSession s_scheme;
    s_scheme.set_doc_root(root_);
    s_scheme.set_client_ip("10.0.0.1");
    s_scheme.set_request_uri("/wp-content/scheme_guard/doc.txt");
    s_scheme.set_status_code(200);
    s_scheme.add_existing_file(sub_scheme + "/doc.txt");
    EXPECT_EQ(run_uri_map(s_scheme.handle()), LSI_DENY);
    EXPECT_EQ(s_scheme.get_status_code(), 403);

    MockSession s_dots;
    s_dots.set_doc_root(root_);
    s_dots.set_request_uri("/uploads/a..b.php");
    EXPECT_EQ(std::string(expr_expand_var(s_dots.handle(), "%{REQUEST_FILENAME}")),
              root_ + "/uploads/a..b.php");
    s_dots.set_request_uri("/uploads/../secret.php");
    EXPECT_EQ(std::string(expr_expand_var(s_dots.handle(), "%{REQUEST_FILENAME}")), "");
    {
        expr_node_t *dot_neg = expr_parse("%{REQUEST_FILENAME} !~ m#/secret\\.php$#");
        ASSERT_NE(dot_neg, nullptr);
        EXPECT_EQ(expr_eval(s_dots.handle(), dot_neg), -1);
        expr_free(dot_neg);
    }
}

TEST_F(Phase4OptionsIndexesTest,
       OptionsMinusIndexesBlocksOlsAutoindexRedirectWhileAllowingCustomIndex)
{
    /* Non-empty directory with Options -Indexes and a non-index file (readme.txt),
     * matching the stock OLS 1.8.x E2E scenario where OLS HSPS_FILE_MAP rewrites
     * unresolved directories to /_autoindex/default.php (setting LS_AI_PATH). */
    std::string sub = mksub("emptydir");
    write_file_str(sub + "/readme.txt", "not-an-index\n");
    write_file_str(sub + "/welcome.txt", "custom-index\n");
    write_file_str(sub + "/.htaccess", "Options -Indexes\n");

    /* 1. OLS 1.8.x autoindex in HTTP_AUTH (/_autoindex/default.php + LS_AI_PATH) -> 403 */
    MockSession s_ai_auth;
    s_ai_auth.set_doc_root(root_);
    s_ai_auth.set_request_uri("/emptydir/");
    s_ai_auth.set_status_code(200);
    EXPECT_EQ(run_uri_map(s_ai_auth.handle()), LSI_OK);
    s_ai_auth.set_request_uri("/_autoindex/default.php");
    s_ai_auth.add_env_var("LS_AI_PATH", sub);
    EXPECT_EQ(run_hook_at(LSI_HKPT_HTTP_AUTH, s_ai_auth.handle()), LSI_DENY);
    EXPECT_EQ(s_ai_auth.get_status_code(), 403);

    /* 2. Custom autoIndexURI alias outside doc_root in HTTP_AUTH -> 403 */
    MockSession s_ai_custom;
    s_ai_custom.set_doc_root(root_);
    s_ai_custom.set_request_uri("/emptydir/");
    s_ai_custom.set_status_code(200);
    EXPECT_EQ(run_uri_map(s_ai_custom.handle()), LSI_OK);
    s_ai_custom.set_request_uri("/_custom_ai/listing.php");
    EXPECT_EQ(run_hook_at(LSI_HKPT_HTTP_AUTH, s_ai_custom.handle()), LSI_DENY);
    EXPECT_EQ(s_ai_custom.get_status_code(), 403);

    /* 3. Direct URI_MAP re-entry for /_autoindex/default.php -> 403 */
    MockSession s_ai_reentry;
    s_ai_reentry.set_doc_root(root_);
    s_ai_reentry.set_request_uri("/emptydir/");
    s_ai_reentry.set_status_code(200);
    EXPECT_EQ(run_uri_map(s_ai_reentry.handle()), LSI_OK);
    s_ai_reentry.set_request_uri("/_autoindex/default.php");
    s_ai_reentry.add_env_var("LS_AI_PATH", sub);
    EXPECT_EQ(run_uri_map(s_ai_reentry.handle()), LSI_DENY);
    EXPECT_EQ(s_ai_reentry.get_status_code(), 403);

    /* 4. OLS 1.9.5 native autoindex (URI stays /emptydir/ into HTTP_AUTH) -> 403 */
    MockSession s_native;
    s_native.set_doc_root(root_);
    s_native.set_request_uri("/emptydir/");
    s_native.set_status_code(200);
    EXPECT_EQ(run_uri_map(s_native.handle()), LSI_OK);
    EXPECT_EQ(run_hook_at(LSI_HKPT_HTTP_AUTH, s_native.handle()), LSI_DENY);
    EXPECT_EQ(s_native.get_status_code(), 403);

    /* 5. Legitimate vhost custom indexFiles (/emptydir/welcome.txt on disk) -> 200 */
    MockSession s_custom_idx;
    s_custom_idx.set_doc_root(root_);
    s_custom_idx.set_request_uri("/emptydir/");
    s_custom_idx.set_status_code(200);
    s_custom_idx.add_existing_file(sub + "/welcome.txt");
    EXPECT_EQ(run_uri_map(s_custom_idx.handle()), LSI_OK);
    s_custom_idx.set_request_uri("/emptydir/welcome.txt");
    EXPECT_EQ(run_hook_at(LSI_HKPT_HTTP_AUTH, s_custom_idx.handle()), LSI_OK);
    EXPECT_EQ(s_custom_idx.get_status_code(), 200);
}

TEST_F(Phase4OptionsIndexesTest, WordPressHomepageLSCachePreservedWhileIndexAclStillVetoes)
{
    /* Realistic WordPress + LiteSpeed Cache 7.x root with Options -Indexes,
     * <FilesMatch> hardening (non-matching index.php), BotChallengePreset ai-bots,
     * CacheKeyModify, and wp-content/uploads/.htaccess descendant. */
    write_file_str(root_ + "/index.php", "<?php echo 'wp';\n");
    write_file_str(root_ + "/wp-config.php", "<?php // secret\n");
    mksub("wp-content");
    std::string uploads = mksub("wp-content/uploads");
    write_file_str(uploads + "/.htaccess", "Options -Indexes\n"
                                           "<FilesMatch \"\\.php$\">\n"
                                           "    Require all denied\n"
                                           "</FilesMatch>\n");
    write_file_str(root_ + "/.htaccess",
                   "<IfModule LiteSpeed>\n"
                   "CacheLookup on\n"
                   "RewriteEngine On\n"
                   "RewriteRule .* - [E=Cache-Control:no-autoflush]\n"
                   "CacheKeyModify -qs:fbclid\n"
                   "CacheKeyModify -qs:gclid\n"
                   "</IfModule>\n"
                   "Options -Indexes\n"
                   "<FilesMatch \"^(\\.htaccess|wp-config\\.php|xmlrpc\\.php)$\">\n"
                   "    Require all denied\n"
                   "</FilesMatch>\n"
                   "BotChallenge On\n"
                   "BotChallengeMode on-demand\n"
                   "BotChallengePreset ai-bots\n"
                   "BotChallengeConnLimit 50000\n"
                   "RewriteEngine On\n"
                   "RewriteBase /\n"
                   "RewriteRule ^index\\.php$ - [L]\n"
                   "RewriteCond %{REQUEST_FILENAME} !-f\n"
                   "RewriteCond %{REQUEST_FILENAME} !-d\n"
                   "RewriteRule . /index.php [L]\n");

    /* Verify CacheKeyModify produces zero unknown_directives and zero hard_errors */
    htaccess_parse_diag_t diag = {};
    std::string ht_content;
    {
        std::ifstream ifs(root_ + "/.htaccess");
        ht_content.assign(std::istreambuf_iterator<char>(ifs), std::istreambuf_iterator<char>());
    }
    htaccess_directive_t *parsed = nullptr;
    ASSERT_EQ(htaccess_parse_ex(ht_content.c_str(), ht_content.size(), ".htaccess", &parsed, &diag),
              HTACCESS_PARSE_OK);
    ASSERT_NE(parsed, nullptr);
    EXPECT_EQ(diag.hard_errors, 0);
    EXPECT_EQ(diag.unknown_directives, 0);
    htaccess_directives_free(parsed);

    /* Malformed CacheKeyModify inputs (empty, comment, empty quotes, nonsense, trailing #)
     * must all record hard syntax errors cleanly, matching litehttpd-audit. */
    const char *bad_ckm_cases[] = {
        "CacheKeyModify\n",
        "CacheKeyModify # comment\n",
        "CacheKeyModify \"\"\n",
        "CacheKeyModify nonsense\n",
        "CacheKeyModify -qs:fbclid # trailing\n",
    };
    for (const char *bad_ckm : bad_ckm_cases) {
        htaccess_parse_diag_t bad_diag = {};
        htaccess_directive_t *bad_parsed = nullptr;
        (void)htaccess_parse_ex(bad_ckm, strlen(bad_ckm), ".htaccess", &bad_parsed, &bad_diag);
        EXPECT_GT(bad_diag.hard_errors, 0) << "Expected syntax error for: " << bad_ckm;
        htaccess_directives_free(bad_parsed);
    }

    /* Valid CacheKeyModify sandwiched between RewriteCond and RewriteRule preserves RewriteCond */
    {
        const char *sandwich = "RewriteEngine On\n"
                               "RewriteCond %{QUERY_STRING} ^go=1$\n"
                               "CacheKeyModify -qs:fbclid\n"
                               "RewriteRule ^test$ /target [L]\n";
        htaccess_parse_diag_t sdiag = {};
        htaccess_directive_t *sparsed = nullptr;
        ASSERT_EQ(htaccess_parse_ex(sandwich, strlen(sandwich), ".htaccess", &sparsed, &sdiag),
                  HTACCESS_PARSE_OK);
        EXPECT_EQ(sdiag.hard_errors, 0);
        EXPECT_EQ(sdiag.unknown_directives, 0);
        const htaccess_directive_t *rw = sparsed;
        while (rw && rw->type != DIR_REWRITE_RULE)
            rw = rw->next;
        ASSERT_NE(rw, nullptr);
        EXPECT_NE(rw->data.rewrite_rule.conditions, nullptr);
        htaccess_directives_free(sparsed);
    }

    mod_htaccess_cleanup(&litehttpd_htaccess);
    ASSERT_EQ(litehttpd_htaccess.init_pf(&litehttpd_htaccess), LSI_OK);

    /* 1. Homepage GET / MUST NOT veto early LSCache (modcache stays unset, cache-control is
     *    only no-autoflush — NOT no-cache!), AND a subsequent LSCache HIT (handler="module"
     *    leaving URI at "/") MUST pass on_http_auth with 200 instead of 403, while a non-module
     *    unresolved directory request still receives 403 under Options -Indexes. */
    MockSession s_home;
    s_home.set_doc_root(root_);
    s_home.set_client_ip("10.0.0.1");
    s_home.set_method("GET");
    s_home.set_request_uri("/");
    s_home.set_status_code(200);
    s_home.add_existing_file(root_ + "/index.php");
    EXPECT_EQ(run_hook_at(LSI_HKPT_URI_MAP, s_home.handle()), LSI_OK);
    EXPECT_FALSE(s_home.has_env_var("modcache"));
    EXPECT_NE(s_home.get_env_var("cache-control"), "no-cache");
    /* Simulate mod_cache HIT at URI_MAP -10 setting handler type "module" */
    s_home.set_req_handler_type("module");
    EXPECT_EQ(run_uri_map(s_home.handle()), LSI_OK);
    EXPECT_EQ(run_hook_at(LSI_HKPT_HTTP_AUTH, s_home.handle()), LSI_OK);
    EXPECT_EQ(s_home.get_status_code(), 200);

    /* Without module handler (unresolved directory listing), HTTP_AUTH still returns 403 */
    MockSession s_home_nomod;
    s_home_nomod.set_doc_root(root_);
    s_home_nomod.set_client_ip("10.0.0.1");
    s_home_nomod.set_method("GET");
    s_home_nomod.set_request_uri("/");
    s_home_nomod.set_status_code(200);
    s_home_nomod.add_existing_file(root_ + "/index.php");
    EXPECT_EQ(run_uri_map(s_home_nomod.handle()), LSI_OK);
    EXPECT_EQ(run_hook_at(LSI_HKPT_HTTP_AUTH, s_home_nomod.handle()), LSI_DENY);
    EXPECT_EQ(s_home_nomod.get_status_code(), 403);

    /* 2. Protected /wp-config.php is still denied (403) */
    MockSession s_cfg;
    s_cfg.set_doc_root(root_);
    s_cfg.set_client_ip("10.0.0.1");
    s_cfg.set_method("GET");
    s_cfg.set_request_uri("/wp-config.php");
    s_cfg.set_status_code(200);
    s_cfg.add_existing_file(root_ + "/wp-config.php");
    EXPECT_EQ(run_uri_map(s_cfg.handle()), LSI_DENY);
    EXPECT_EQ(s_cfg.get_status_code(), 403);

    /* 3. Empty directory with Options -Indexes still vetoes early LSCache (modcache=0) */
    MockSession s_up;
    s_up.set_doc_root(root_);
    s_up.set_client_ip("10.0.0.1");
    s_up.set_method("GET");
    s_up.set_request_uri("/wp-content/uploads/");
    s_up.set_status_code(200);
    EXPECT_EQ(run_hook_at(LSI_HKPT_URI_MAP, s_up.handle()), LSI_OK);
    EXPECT_EQ(s_up.get_env_var("modcache"), "0");
    EXPECT_EQ(s_up.get_env_var("cache-control"), "no-cache");

    /* 4. <FilesMatch "\.php$"> matching existing index.php MUST STILL veto early LSCache */
    std::string sub_php_acl = mksub("php_acl_dir");
    write_file_str(sub_php_acl + "/index.php", "<?php echo 'secret';\n");
    write_file_str(sub_php_acl + "/.htaccess", "<FilesMatch \"\\.php$\">\n"
                                               "    Require ip 10.0.0.1\n"
                                               "</FilesMatch>\n");
    /* 5. Symlinked index.php MUST STILL veto early LSCache (fail-closed) */
    std::string sub_sym_idx = mksub("sym_idx_dir");
    write_file_str(sub_sym_idx + "/real.php", "<?php echo 'real';\n");
    ASSERT_EQ(symlink((sub_sym_idx + "/real.php").c_str(), (sub_sym_idx + "/index.php").c_str()),
              0);
    write_file_str(sub_sym_idx + "/.htaccess", "Options -Indexes\n");

    mod_htaccess_cleanup(&litehttpd_htaccess);
    ASSERT_EQ(litehttpd_htaccess.init_pf(&litehttpd_htaccess), LSI_OK);

    MockSession s_php_acl;
    s_php_acl.set_doc_root(root_);
    s_php_acl.set_client_ip("203.0.113.99");
    s_php_acl.set_method("GET");
    s_php_acl.set_request_uri("/php_acl_dir/");
    s_php_acl.set_status_code(200);
    s_php_acl.add_existing_file(sub_php_acl + "/index.php");
    EXPECT_EQ(run_hook_at(LSI_HKPT_URI_MAP, s_php_acl.handle()), LSI_OK);
    EXPECT_EQ(s_php_acl.get_env_var("modcache"), "0");
    EXPECT_EQ(s_php_acl.get_env_var("cache-control"), "no-cache");

    MockSession s_sym;
    s_sym.set_doc_root(root_);
    s_sym.set_client_ip("10.0.0.1");
    s_sym.set_method("GET");
    s_sym.set_request_uri("/sym_idx_dir/");
    s_sym.set_status_code(200);
    s_sym.add_existing_file(sub_sym_idx + "/index.php");
    EXPECT_EQ(run_hook_at(LSI_HKPT_URI_MAP, s_sym.handle()), LSI_OK);
    EXPECT_EQ(s_sym.get_env_var("modcache"), "0");
    EXPECT_EQ(s_sym.get_env_var("cache-control"), "no-cache");

    /* 6. DirectoryIndex disabled + Options -Indexes alongside index.php MUST veto early LSCache */
    std::string sub_di_off = mksub("di_disabled_dir");
    write_file_str(sub_di_off + "/index.php", "<?php echo 'unused';\n");
    write_file_str(sub_di_off + "/.htaccess", "DirectoryIndex disabled\nOptions -Indexes\n");

    /* 7. Custom vhost indexFiles (welcome.txt) alongside dummy index.html: store-time veto in
     *    on_http_auth prevents authorized clients from ever populating public LSCache, while
     *    unauthorized clients receive 403 */
    std::string sub_custom_alongside = mksub("custom_idx_with_html");
    write_file_str(sub_custom_alongside + "/index.html", "<h1>dummy</h1>\n");
    write_file_str(sub_custom_alongside + "/welcome.txt", "secret-welcome\n");
    write_file_str(sub_custom_alongside + "/.htaccess", "CacheLookup on\n"
                                                        "<Files \"welcome.txt\">\n"
                                                        "    Require ip 10.0.0.1\n"
                                                        "</Files>\n");

    /* 8. Vhost subdirectory indexFiles (private/index.html) alongside parent index.html:
     *    store-time veto in on_http_auth prevents authorized clients from populating LSCache,
     *    while unauthorized clients receive 403 */
    std::string sub_parent_with_idx = mksub("parent_with_idx");
    std::string sub_parent_priv = mksub("parent_with_idx/private");
    write_file_str(sub_parent_with_idx + "/index.html", "<h1>parent</h1>\n");
    write_file_str(sub_parent_with_idx + "/.htaccess", "CacheLookup on\n");
    write_file_str(sub_parent_priv + "/index.html", "<h1>private</h1>\n");
    write_file_str(sub_parent_priv + "/.htaccess", "Require ip 10.0.0.1\n");

    mod_htaccess_cleanup(&litehttpd_htaccess);
    ASSERT_EQ(litehttpd_htaccess.init_pf(&litehttpd_htaccess), LSI_OK);

    MockSession s_di_off;
    s_di_off.set_doc_root(root_);
    s_di_off.set_client_ip("10.0.0.1");
    s_di_off.set_method("GET");
    s_di_off.set_request_uri("/di_disabled_dir/");
    s_di_off.set_status_code(200);
    s_di_off.add_existing_file(sub_di_off + "/index.php");
    EXPECT_EQ(run_hook_at(LSI_HKPT_URI_MAP, s_di_off.handle()), LSI_OK);
    EXPECT_EQ(s_di_off.get_env_var("modcache"), "0");
    EXPECT_EQ(s_di_off.get_env_var("cache-control"), "no-cache");

    MockSession s_cust_allow;
    s_cust_allow.set_doc_root(root_);
    s_cust_allow.set_client_ip("10.0.0.1");
    s_cust_allow.set_method("GET");
    s_cust_allow.set_request_uri("/custom_idx_with_html/");
    s_cust_allow.set_status_code(200);
    s_cust_allow.add_existing_file(sub_custom_alongside + "/index.html");
    s_cust_allow.add_existing_file(sub_custom_alongside + "/welcome.txt");
    EXPECT_EQ(run_uri_map(s_cust_allow.handle()), LSI_OK);
    s_cust_allow.set_request_uri("/custom_idx_with_html/welcome.txt");
    EXPECT_EQ(run_hook_at(LSI_HKPT_HTTP_AUTH, s_cust_allow.handle()), LSI_OK);
    EXPECT_EQ(s_cust_allow.get_env_var("modcache"), "0");
    EXPECT_EQ(s_cust_allow.get_env_var("cache-control"), "no-cache");

    MockSession s_cust_deny;
    s_cust_deny.set_doc_root(root_);
    s_cust_deny.set_client_ip("203.0.113.99");
    s_cust_deny.set_method("GET");
    s_cust_deny.set_request_uri("/custom_idx_with_html/");
    s_cust_deny.set_status_code(200);
    s_cust_deny.add_existing_file(sub_custom_alongside + "/index.html");
    s_cust_deny.add_existing_file(sub_custom_alongside + "/welcome.txt");
    EXPECT_EQ(run_uri_map(s_cust_deny.handle()), LSI_OK);
    s_cust_deny.set_request_uri("/custom_idx_with_html/welcome.txt");
    EXPECT_EQ(run_hook_at(LSI_HKPT_HTTP_AUTH, s_cust_deny.handle()), LSI_DENY);
    EXPECT_EQ(s_cust_deny.get_status_code(), 403);

    MockSession s_sub_allow;
    s_sub_allow.set_doc_root(root_);
    s_sub_allow.set_client_ip("10.0.0.1");
    s_sub_allow.set_method("GET");
    s_sub_allow.set_request_uri("/parent_with_idx/");
    s_sub_allow.set_status_code(200);
    s_sub_allow.add_existing_file(sub_parent_with_idx + "/index.html");
    s_sub_allow.add_existing_file(sub_parent_priv + "/index.html");
    EXPECT_EQ(run_uri_map(s_sub_allow.handle()), LSI_OK);
    s_sub_allow.set_request_uri("/parent_with_idx/private/index.html");
    EXPECT_EQ(run_hook_at(LSI_HKPT_HTTP_AUTH, s_sub_allow.handle()), LSI_OK);
    EXPECT_EQ(s_sub_allow.get_env_var("modcache"), "0");
    EXPECT_EQ(s_sub_allow.get_env_var("cache-control"), "no-cache");

    MockSession s_sub_deny;
    s_sub_deny.set_doc_root(root_);
    s_sub_deny.set_client_ip("203.0.113.99");
    s_sub_deny.set_method("GET");
    s_sub_deny.set_request_uri("/parent_with_idx/");
    s_sub_deny.set_status_code(200);
    s_sub_deny.add_existing_file(sub_parent_with_idx + "/index.html");
    s_sub_deny.add_existing_file(sub_parent_priv + "/index.html");
    EXPECT_EQ(run_uri_map(s_sub_deny.handle()), LSI_OK);
    s_sub_deny.set_request_uri("/parent_with_idx/private/index.html");
    EXPECT_EQ(run_hook_at(LSI_HKPT_HTTP_AUTH, s_sub_deny.handle()), LSI_DENY);
    EXPECT_EQ(s_sub_deny.get_status_code(), 403);
}

TEST_F(Phase4OptionsIndexesTest, Ols196WarmStaticUrlCacheHitAndNativeAutoIndex)
{
    /* 1. OLS 1.9.6 warm StaticUrlFileCache HIT: preUriMap() sets modcache=0 before
     *    URI_MAP (-20), processURIEx() sets m_pRealPath=NULL and leaves URI at "/",
     *    while index.html is a regular non-symlink file and no <Files> rule targets it.
     *    Must return 200 OK instead of false-positive 403. */
    std::string static_dir = mksub("static_sfc");
    write_file_str(static_dir + "/index.html", "<h1>ok</h1>\n");
    write_file_str(static_dir + "/.htaccess", "Options -Indexes\n");

    MockSession s_hit;
    s_hit.set_doc_root(root_);
    s_hit.set_client_ip("10.0.0.1");
    s_hit.set_method("GET");
    s_hit.set_request_uri("/static_sfc/");
    s_hit.set_status_code(200);
    s_hit.add_env_var("modcache", "0"); /* preUriMap() signal */
    EXPECT_EQ(run_hook_at(LSI_HKPT_URI_MAP, s_hit.handle()), LSI_OK);
    EXPECT_EQ(run_uri_map(s_hit.handle()), LSI_OK);
    EXPECT_EQ(run_hook_at(LSI_HKPT_HTTP_AUTH, s_hit.handle()), LSI_OK);
    EXPECT_EQ(s_hit.get_status_code(), 200);

    /* 2. OLS 1.9.6 Native AutoIndex sets m_pRealPath to the directory path even if
     *    modcache=0 was set by a vhost rule and an unused index.html exists. Must DENY 403. */
    MockSession s_autoidx;
    s_autoidx.set_doc_root(root_);
    s_autoidx.set_client_ip("10.0.0.1");
    s_autoidx.set_method("GET");
    s_autoidx.set_request_uri("/static_sfc/");
    s_autoidx.set_status_code(200);
    s_autoidx.add_env_var("modcache", "0");
    EXPECT_EQ(run_hook_at(LSI_HKPT_URI_MAP, s_autoidx.handle()), LSI_OK);
    EXPECT_EQ(run_uri_map(s_autoidx.handle()), LSI_OK);
    s_autoidx.set_req_file_path(static_dir + "/");
    EXPECT_EQ(run_hook_at(LSI_HKPT_HTTP_AUTH, s_autoidx.handle()), LSI_DENY);
    EXPECT_EQ(s_autoidx.get_status_code(), 403);

    /* 3. When <Files "index.html"> restricts index.html, warm StaticUrlFileCache HIT
     *    MUST fail closed (403) rather than bypassing the <Files> ACL. */
    std::string acl_dir = mksub("static_sfc_acl");
    write_file_str(acl_dir + "/index.html", "<h1>secret</h1>\n");
    write_file_str(acl_dir + "/.htaccess", "Options -Indexes\n"
                                           "<Files \"index.html\">\n"
                                           "    Require ip 10.0.0.1\n"
                                           "</Files>\n");
    MockSession s_acl;
    s_acl.set_doc_root(root_);
    s_acl.set_client_ip("203.0.113.55");
    s_acl.set_method("GET");
    s_acl.set_request_uri("/static_sfc_acl/");
    s_acl.set_status_code(200);
    s_acl.add_env_var("modcache", "0");
    EXPECT_EQ(run_hook_at(LSI_HKPT_URI_MAP, s_acl.handle()), LSI_OK);
    EXPECT_EQ(run_uri_map(s_acl.handle()), LSI_OK);
    EXPECT_EQ(run_hook_at(LSI_HKPT_HTTP_AUTH, s_acl.handle()), LSI_DENY);
    EXPECT_EQ(s_acl.get_status_code(), 403);

    /* 4. PHP-only directory (index.php, no static HTML index) is never served by
     *    StaticUrlFileCache -> must still DENY 403 even if modcache=0 is present. */
    std::string php_dir = mksub("php_only_sfc");
    write_file_str(php_dir + "/index.php", "<?php echo 'hi';\n");
    write_file_str(php_dir + "/.htaccess", "Options -Indexes\n");
    MockSession s_php;
    s_php.set_doc_root(root_);
    s_php.set_client_ip("10.0.0.1");
    s_php.set_method("GET");
    s_php.set_request_uri("/php_only_sfc/");
    s_php.set_status_code(200);
    s_php.add_env_var("modcache", "0");
    EXPECT_EQ(run_hook_at(LSI_HKPT_URI_MAP, s_php.handle()), LSI_OK);
    EXPECT_EQ(run_uri_map(s_php.handle()), LSI_OK);
    EXPECT_EQ(run_hook_at(LSI_HKPT_HTTP_AUTH, s_php.handle()), LSI_DENY);
    EXPECT_EQ(s_php.get_status_code(), 403);

    /* 5. Symlinked index.html fails closed (403) even under warm StaticUrlFileCache. */
    std::string sym_dir = mksub("sym_sfc");
    write_file_str(sym_dir + "/real.html", "<h1>real</h1>\n");
    ASSERT_EQ(symlink((sym_dir + "/real.html").c_str(), (sym_dir + "/index.html").c_str()), 0);
    write_file_str(sym_dir + "/.htaccess", "Options -Indexes\n");
    MockSession s_sym;
    s_sym.set_doc_root(root_);
    s_sym.set_client_ip("10.0.0.1");
    s_sym.set_method("GET");
    s_sym.set_request_uri("/sym_sfc/");
    s_sym.set_status_code(200);
    s_sym.add_env_var("modcache", "0");
    EXPECT_EQ(run_hook_at(LSI_HKPT_URI_MAP, s_sym.handle()), LSI_OK);
    EXPECT_EQ(run_uri_map(s_sym.handle()), LSI_OK);
    EXPECT_EQ(run_hook_at(LSI_HKPT_HTTP_AUTH, s_sym.handle()), LSI_DENY);
    EXPECT_EQ(s_sym.get_status_code(), 403);
}

} // namespace
