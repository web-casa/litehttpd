/**
 * test_exec_rewrite.cpp - Unit tests for RewriteRule execution layer
 *
 * Tests the module-side rewrite execution:
 * - RewriteEngine On/Off detection
 * - rebuild_rewrite_text() output correctness
 * - exec_rewrite_rules() with NULL g_api (stock OLS)
 *
 * Note: Actual regex matching and URI rewriting are handled by OLS's
 * RewriteEngine, not tested here. These tests verify the module's
 * parsing → text reconstruction → API delegation path.
 */
#include <gtest/gtest.h>
#include <cstring>
#include <cstdlib>
#include <fstream>
#include <string>
#include <sys/stat.h>
#include <unistd.h>

#include "mock_lsiapi.h"

extern "C" {
#include "htaccess_parser.h"
#include "htaccess_directive.h"
#include "htaccess_exec_rewrite.h"
#include "htaccess_rewrite_native.h"
}

class ExecRewriteTest : public ::testing::Test {
  protected:
    void SetUp() override
    {
        mock_lsiapi::reset_global_state();
        session_.reset();
    }

    MockSession session_;

    htaccess_directive_t *parse(const std::string &content)
    {
        return htaccess_parse(content.c_str(), content.size(), "/test/.htaccess");
    }
};

/* ================================================================== */
/*  RewriteEngine On/Off detection                                     */
/* ================================================================== */

TEST_F(ExecRewriteTest, EngineOffReturnsZero)
{
    auto *d = parse("RewriteEngine Off\n"
                    "RewriteRule ^/test$ /new [L]\n");
    ASSERT_NE(d, nullptr);

    int rc = exec_rewrite_rules(session_.handle(), d);
    EXPECT_EQ(rc, 0); /* Engine off → no processing */

    htaccess_directives_free(d);
}

TEST_F(ExecRewriteTest, NoEngineDirectiveReturnsZero)
{
    auto *d = parse("RewriteRule ^/test$ /new [L]\n");
    ASSERT_NE(d, nullptr);

    int rc = exec_rewrite_rules(session_.handle(), d);
    EXPECT_EQ(rc, 0); /* No RewriteEngine directive → off by default */

    htaccess_directives_free(d);
}

TEST_F(ExecRewriteTest, EngineOnStockOlsRunsNativeEngine)
{
    /* g_api is NULL in test mode → stock OLS → the built-in engine runs.
     * This was previously -1 (unsupported); the native engine landed. */
    session_.set_request_uri("/test");
    auto *d = parse("RewriteEngine On\n"
                    "RewriteRule ^/test$ /new [L]\n");
    ASSERT_NE(d, nullptr);

    int rc = exec_rewrite_rules(session_.handle(), d);
    EXPECT_EQ(rc, 1); /* internal rewrite applied */
    EXPECT_EQ(session_.get_internal_uri(), "/new");

    htaccess_directives_free(d);
}

TEST_F(ExecRewriteTest, NoRewriteRulesReturnsZero)
{
    session_.set_request_uri("/x");
    auto *d = parse("RewriteEngine On\n");
    ASSERT_NE(d, nullptr);

    int rc = exec_rewrite_rules(session_.handle(), d);
    EXPECT_EQ(rc, 0); /* engine on, no rules, nothing happened */

    htaccess_directives_free(d);
}

/* ================================================================== */
/*  Native engine behaviour                                            */
/* ================================================================== */

TEST_F(ExecRewriteTest, Native_WordPress_FrontController)
{
    /* The single most important real-world pattern: everything that is
     * not a real file or dir goes to index.php. */
    session_.set_request_uri("/2026/10/some-post/");
    auto *d = parse("RewriteEngine On\n"
                    "RewriteCond %{REQUEST_FILENAME} !-f\n"
                    "RewriteCond %{REQUEST_FILENAME} !-d\n"
                    "RewriteRule . /index.php [L]\n");
    ASSERT_NE(d, nullptr);
    /* docroot has no such file → conds pass */
    int rc = exec_rewrite_rules(session_.handle(), d);
    EXPECT_EQ(rc, 1);
    EXPECT_EQ(session_.get_internal_uri(), "/index.php");
    htaccess_directives_free(d);
}

TEST_F(ExecRewriteTest, Native_BackreferenceSubstitution)
{
    session_.set_request_uri("/old/hello-world");
    auto *d = parse("RewriteEngine On\n"
                    "RewriteRule ^/old/(.*)$ /new/$1 [L]\n");
    ASSERT_NE(d, nullptr);
    int rc = exec_rewrite_rules(session_.handle(), d);
    EXPECT_EQ(rc, 1);
    EXPECT_EQ(session_.get_internal_uri(), "/new/hello-world");
    htaccess_directives_free(d);
}

TEST_F(ExecRewriteTest, Native_ExternalRedirectFlag)
{
    session_.set_request_uri("/gone-page");
    auto *d = parse("RewriteEngine On\n"
                    "RewriteRule ^/gone-page$ https://example.com/ [R=301,L]\n");
    ASSERT_NE(d, nullptr);
    int rc = exec_rewrite_rules(session_.handle(), d);
    EXPECT_EQ(rc, 301);
    EXPECT_EQ(session_.get_status_code(), 301);
    EXPECT_EQ(session_.get_response_header("Location"), "https://example.com/");
    htaccess_directives_free(d);
}

TEST_F(ExecRewriteTest, Native_ForbiddenFlag)
{
    session_.set_request_uri("/secret");
    auto *d = parse("RewriteEngine On\n"
                    "RewriteRule ^/secret - [F]\n");
    ASSERT_NE(d, nullptr);
    int rc = exec_rewrite_rules(session_.handle(), d);
    EXPECT_EQ(rc, 403);
    htaccess_directives_free(d);
}

TEST_F(ExecRewriteTest, Native_NoMatchLeavesUriAlone)
{
    session_.set_request_uri("/api/v1");
    auto *d = parse("RewriteEngine On\n"
                    "RewriteRule ^/wp-admin /index.php [L]\n");
    ASSERT_NE(d, nullptr);
    int rc = exec_rewrite_rules(session_.handle(), d);
    EXPECT_EQ(rc, 0);
    EXPECT_EQ(session_.get_request_uri(), "/api/v1");
    htaccess_directives_free(d);
}

TEST_F(ExecRewriteTest, Native_CondBlocksRuleWhenFileExists)
{
    /* REQUEST_FILENAME -f: file exists → '!' fails → rule skipped */
    session_.set_doc_root("/tmp");
    session_.set_request_uri("/wp-content/uploads/2020/a.jpg");
    /* the engine stats the real filesystem — create the file for -f */
    system("mkdir -p /tmp/wp-content/uploads/2020 && touch /tmp/wp-content/uploads/2020/a.jpg");
    auto *d = parse("RewriteEngine On\n"
                    "RewriteCond %{REQUEST_FILENAME} !-f\n"
                    "RewriteRule . /index.php [L]\n");
    ASSERT_NE(d, nullptr);
    int rc = exec_rewrite_rules(session_.handle(), d);
    EXPECT_EQ(rc, 0);
    EXPECT_EQ(session_.get_request_uri(), "/wp-content/uploads/2020/a.jpg");
    htaccess_directives_free(d);
    system("rm -rf /tmp/wp-content");
}

TEST_F(ExecRewriteTest, Native_QSAAppendsOriginalQuery)
{
    session_.set_request_uri("/search");
    session_.set_query_string("lang=zh");
    auto *d = parse("RewriteEngine On\n"
                    "RewriteRule ^/search$ /results?mode=full [QSA,L]\n");
    ASSERT_NE(d, nullptr);
    int rc = exec_rewrite_rules(session_.handle(), d);
    EXPECT_EQ(rc, 1);
    EXPECT_EQ(session_.get_internal_uri(), "/results?mode=full&lang=zh");
    htaccess_directives_free(d);
}

/* ================================================================== */
/*  rebuild_rewrite_text() correctness                                 */
/* ================================================================== */

TEST_F(ExecRewriteTest, RebuildWordPress)
{
    auto *d = parse("RewriteEngine On\n"
                    "RewriteBase /\n"
                    "RewriteCond %{REQUEST_FILENAME} !-f\n"
                    "RewriteCond %{REQUEST_FILENAME} !-d\n"
                    "RewriteRule . /index.php [L]\n");
    ASSERT_NE(d, nullptr);

    int text_len = 0;
    char *text = rebuild_rewrite_text(d, &text_len);
    ASSERT_NE(text, nullptr);
    EXPECT_GT(text_len, 0);

    /* Should contain RewriteBase, RewriteCond and RewriteRule lines */
    std::string t(text, text_len);
    EXPECT_NE(t.find("RewriteBase /"), std::string::npos);
    EXPECT_NE(t.find("RewriteCond %{REQUEST_FILENAME} !-f"), std::string::npos);
    EXPECT_NE(t.find("RewriteCond %{REQUEST_FILENAME} !-d"), std::string::npos);
    EXPECT_NE(t.find("RewriteRule . /index.php [L]"), std::string::npos);

    /* Should NOT contain RewriteEngine (handled separately by exec logic) */
    EXPECT_EQ(t.find("RewriteEngine"), std::string::npos);

    free(text);
    htaccess_directives_free(d);
}

TEST_F(ExecRewriteTest, RebuildHTTPSRedirect)
{
    auto *d = parse("RewriteEngine On\n"
                    "RewriteCond %{HTTPS} off\n"
                    "RewriteRule (.*) https://%{HTTP_HOST}/$1 [R=301,L]\n");
    ASSERT_NE(d, nullptr);

    int text_len = 0;
    char *text = rebuild_rewrite_text(d, &text_len);
    ASSERT_NE(text, nullptr);

    std::string t(text, text_len);
    EXPECT_NE(t.find("RewriteCond %{HTTPS} off"), std::string::npos);
    EXPECT_NE(t.find("[R=301,L]"), std::string::npos);

    free(text);
    htaccess_directives_free(d);
}

TEST_F(ExecRewriteTest, RebuildCondFlags)
{
    auto *d = parse("RewriteEngine On\n"
                    "RewriteCond %{HTTP_HOST} ^www\\. [NC,OR]\n"
                    "RewriteCond %{HTTPS} off [NC]\n"
                    "RewriteRule (.*) https://example.com/$1 [R=301,L]\n");
    ASSERT_NE(d, nullptr);

    int text_len = 0;
    char *text = rebuild_rewrite_text(d, &text_len);
    ASSERT_NE(text, nullptr);

    std::string t(text, text_len);
    EXPECT_NE(t.find("[NC,OR]"), std::string::npos);
    EXPECT_NE(t.find("[NC]"), std::string::npos);

    free(text);
    htaccess_directives_free(d);
}

TEST_F(ExecRewriteTest, RebuildNoRulesReturnsNull)
{
    auto *d = parse("RewriteEngine On\n");
    ASSERT_NE(d, nullptr);

    int text_len = 0;
    char *text = rebuild_rewrite_text(d, &text_len);
    EXPECT_EQ(text, nullptr);
    EXPECT_EQ(text_len, 0);

    htaccess_directives_free(d);
}

TEST_F(ExecRewriteTest, RebuildMultipleRules)
{
    auto *d = parse("RewriteEngine On\n"
                    "RewriteRule ^old1$ /new1 [R=301,L]\n"
                    "RewriteRule ^old2$ /new2 [R=302,L]\n"
                    "RewriteRule .* - [F]\n");
    ASSERT_NE(d, nullptr);

    int text_len = 0;
    char *text = rebuild_rewrite_text(d, &text_len);
    ASSERT_NE(text, nullptr);

    std::string t(text, text_len);
    EXPECT_NE(t.find("RewriteRule ^old1$ /new1 [R=301,L]"), std::string::npos);
    EXPECT_NE(t.find("RewriteRule ^old2$ /new2 [R=302,L]"), std::string::npos);
    EXPECT_NE(t.find("RewriteRule .* - [F]"), std::string::npos);

    free(text);
    htaccess_directives_free(d);
}

/* ------------------------------------------------------------------ */
/*  rebuild_rewrite_text: RewriteCond flags_raw lossless round-trip     */
/* ------------------------------------------------------------------ */

TEST_F(ExecRewriteTest, RebuildRewriteTextPreservesCondFlags)
{
    htaccess_directive_t *d = parse("RewriteEngine On\n"
                                    "RewriteCond %{REQUEST_FILENAME} !-f [NC,OR]\n"
                                    "RewriteCond %{REQUEST_FILENAME} !-d\n"
                                    "RewriteRule ^(.*)$ index.php [L,QSA]\n");
    ASSERT_NE(d, nullptr);

    int text_len = 0;
    char *text = rebuild_rewrite_text(d, &text_len);
    ASSERT_NE(text, nullptr);

    std::string t(text, text_len);
    EXPECT_NE(t.find("[NC,OR]"), std::string::npos)
        << "RewriteCond [NC,OR] flags should be preserved";
    EXPECT_NE(t.find("RewriteCond %{REQUEST_FILENAME} !-d\n"), std::string::npos)
        << "Unflagged RewriteCond should appear without flags";

    free(text);
    htaccess_directives_free(d);
}

/* ------------------------------------------------------------------ */
/*  Fingerprint tests: different flags/conds produce distinct text      */
/* ------------------------------------------------------------------ */

TEST_F(ExecRewriteTest, DifferentRuleFlagsProduceDifferentText)
{
    htaccess_directive_t *d1 = parse("RewriteEngine On\n"
                                     "RewriteRule ^(.*)$ /new [L]\n");
    htaccess_directive_t *d2 = parse("RewriteEngine On\n"
                                     "RewriteRule ^(.*)$ /new [R=301,L]\n");
    ASSERT_NE(d1, nullptr);
    ASSERT_NE(d2, nullptr);

    int len1 = 0, len2 = 0;
    char *t1 = rebuild_rewrite_text(d1, &len1);
    char *t2 = rebuild_rewrite_text(d2, &len2);
    ASSERT_NE(t1, nullptr);
    ASSERT_NE(t2, nullptr);

    EXPECT_NE(std::string(t1, len1), std::string(t2, len2))
        << "Changing [L] to [R=301,L] must produce different text";

    free(t1);
    free(t2);
    htaccess_directives_free(d1);
    htaccess_directives_free(d2);
}

TEST_F(ExecRewriteTest, DifferentCondPatternsProduceDifferentText)
{
    htaccess_directive_t *d1 = parse("RewriteEngine On\n"
                                     "RewriteCond %{REQUEST_FILENAME} !-f\n"
                                     "RewriteRule ^(.*)$ index.php [L]\n");
    htaccess_directive_t *d2 = parse("RewriteEngine On\n"
                                     "RewriteCond %{REQUEST_FILENAME} !-d\n"
                                     "RewriteRule ^(.*)$ index.php [L]\n");
    ASSERT_NE(d1, nullptr);
    ASSERT_NE(d2, nullptr);

    int len1 = 0, len2 = 0;
    char *t1 = rebuild_rewrite_text(d1, &len1);
    char *t2 = rebuild_rewrite_text(d2, &len2);
    ASSERT_NE(t1, nullptr);
    ASSERT_NE(t2, nullptr);

    EXPECT_NE(std::string(t1, len1), std::string(t2, len2))
        << "Changing !-f to !-d must produce different text";

    free(t1);
    free(t2);
    htaccess_directives_free(d1);
    htaccess_directives_free(d2);
}

TEST_F(ExecRewriteTest, RebuildQuotesTokensWithSpacesOrEmpty)
{
    htaccess_directive_t *d = parse("RewriteEngine On\n"
                                    "RewriteCond %{HTTP_USER_AGENT} \"Microsoft Data Access\"\n"
                                    "RewriteRule ^old$ \"\" [L]\n");
    ASSERT_NE(d, nullptr);

    int len = 0;
    char *t = rebuild_rewrite_text(d, &len);
    ASSERT_NE(t, nullptr);
    std::string out(t, len);
    EXPECT_NE(out.find("\"Microsoft Data Access\""), std::string::npos) << out;
    EXPECT_NE(out.find("RewriteRule ^old$ \"\" [L]"), std::string::npos) << out;

    free(t);
    htaccess_directives_free(d);
}

/* ------------------------------------------------------------------ */
/*  PHP PATH_INFO preservation across per-dir front-controller rewrites */
/* ------------------------------------------------------------------ */

static std::string mk_rw_temp_dir(const char *tag)
{
    std::string tmpl = std::string("/tmp/") + tag + "_XXXXXX";
    std::string buf = tmpl;
    char *p = mkdtemp(&buf[0]);
    return p ? std::string(p) : std::string();
}

static bool touch_rw_file(const std::string &path)
{
    std::ofstream f(path.c_str(), std::ios::binary | std::ios::trunc);
    if (!f.is_open())
        return false;
    f << "<?php\n";
    return f.good();
}

TEST_F(ExecRewriteTest, Native_PhpPathInfoPreservedWithoutDpi)
{
    std::string root = mk_rw_temp_dir("lht_rw_pi");
    ASSERT_FALSE(root.empty());
    ASSERT_TRUE(touch_rw_file(root + "/index.php"));
    ASSERT_TRUE(touch_rw_file(root + "/script.cgi"));
    ASSERT_TRUE(touch_rw_file(root + "/runner"));

    auto *d = parse("RewriteEngine On\n"
                    "RewriteCond %{REQUEST_FILENAME} !-f\n"
                    "RewriteCond %{REQUEST_FILENAME} !-d\n"
                    "RewriteRule . index.php [PT,E=PATH_INFO:$1]\n");
    ASSERT_NE(d, nullptr);

    /* /index.php/login resolves to existing index.php + PATH_INFO /login: preserved */
    session_.set_doc_root(root);
    session_.set_suffix_mime("php", "application/x-httpd-php");
    session_.set_request_uri("/index.php/login");
    int rc = exec_rewrite_rules(session_.handle(), d);
    EXPECT_EQ(rc, 0);
    EXPECT_EQ(session_.get_request_uri(), "/index.php/login");

    /* /login does not start with an existing .php script: rewritten to /index.php */
    MockSession pretty;
    pretty.set_doc_root(root);
    pretty.set_suffix_mime("php", "application/x-httpd-php");
    pretty.set_request_uri("/login");
    EXPECT_EQ(exec_rewrite_rules(pretty.handle(), d), 1);
    EXPECT_EQ(pretty.get_internal_uri(), "/index.php");

    htaccess_directives_free(d);
    unlink((root + "/runner").c_str());
    unlink((root + "/script.cgi").c_str());
    unlink((root + "/index.php").c_str());
    rmdir(root.c_str());
}

TEST_F(ExecRewriteTest, Native_PhpPathInfoDiscardedWithDpiFlag)
{
    std::string root = mk_rw_temp_dir("lht_rw_dpi");
    ASSERT_FALSE(root.empty());
    ASSERT_TRUE(touch_rw_file(root + "/index.php"));
    ASSERT_TRUE(touch_rw_file(root + "/script.cgi"));
    ASSERT_TRUE(touch_rw_file(root + "/runner"));

    auto *d = parse("RewriteEngine On\n"
                    "RewriteRule . /index.php [DPI,L]\n");
    ASSERT_NE(d, nullptr);

    session_.set_doc_root(root);
    session_.set_suffix_mime("php", "application/x-httpd-php");
    session_.set_request_uri("/index.php/login");
    EXPECT_EQ(exec_rewrite_rules(session_.handle(), d), 1);
    EXPECT_EQ(session_.get_internal_uri(), "/index.php");

    htaccess_directives_free(d);
    unlink((root + "/runner").c_str());
    unlink((root + "/script.cgi").c_str());
    unlink((root + "/index.php").c_str());
    rmdir(root.c_str());
}

TEST_F(ExecRewriteTest, Native_PhpPathInfoNotRestoredOnTargetOrQueryChangeAndSubdirNoLoop)
{
    std::string root = mk_rw_temp_dir("lht_rw_pi2");
    ASSERT_FALSE(root.empty());
    ASSERT_TRUE(touch_rw_file(root + "/index.php"));
    ASSERT_TRUE(touch_rw_file(root + "/script.cgi"));
    ASSERT_TRUE(touch_rw_file(root + "/runner"));
    std::string sub = root + "/nextcloud";
    ASSERT_EQ(mkdir(sub.c_str(), 0755), 0);
    ASSERT_TRUE(touch_rw_file(sub + "/index.php"));

    /* 1. Target changed to /other.php: do not re-attach PATH_INFO */
    {
        auto *d = parse("RewriteEngine On\n"
                        "RewriteRule . /other.php [L]\n");
        ASSERT_NE(d, nullptr);
        MockSession s;
        s.set_doc_root(root);
        s.set_suffix_mime("php", "application/x-httpd-php");
        s.set_request_uri("/index.php/login");
        EXPECT_EQ(exec_rewrite_rules(s.handle(), d), 1);
        EXPECT_EQ(s.get_internal_uri(), "/other.php");
        htaccess_directives_free(d);
    }

    /* 2. Query rewritten to ?route=login: do not re-attach PATH_INFO */
    {
        auto *d = parse("RewriteEngine On\n"
                        "RewriteRule ^/index\\.php/(.*)$ /index.php?route=$1 [QSA,L]\n");
        ASSERT_NE(d, nullptr);
        MockSession s;
        s.set_doc_root(root);
        s.set_suffix_mime("php", "application/x-httpd-php");
        s.set_request_uri("/index.php/login");
        EXPECT_EQ(exec_rewrite_rules(s.handle(), d), 1);
        EXPECT_EQ(s.get_internal_uri(), "/index.php?route=login");
        htaccess_directives_free(d);
    }

    /* 3. [QSD] discards existing query string: do not restore */
    {
        auto *d = parse("RewriteEngine On\n"
                        "RewriteRule . /index.php [QSD,L]\n");
        ASSERT_NE(d, nullptr);
        MockSession s;
        s.set_doc_root(root);
        s.set_suffix_mime("php", "application/x-httpd-php");
        s.set_request_uri("/index.php/login");
        s.set_query_string("a=1");
        EXPECT_EQ(exec_rewrite_rules(s.handle(), d), 1);
        EXPECT_EQ(s.get_internal_uri(), "/index.php");
        htaccess_directives_free(d);
    }

    /* 4. Subdirectory /nextcloud/index.php/login: net_changed == 0 -> rc == 0 */
    {
        const char *sub_ht = "RewriteEngine On\n"
                             "RewriteBase /nextcloud/\n"
                             "RewriteRule . index.php [L]\n";
        htaccess_directive_t *d =
            htaccess_parse(sub_ht, strlen(sub_ht), (sub + "/.htaccess").c_str());
        ASSERT_NE(d, nullptr);
        MockSession s;
        s.set_doc_root(root);
        s.set_suffix_mime("php", "application/x-httpd-php");
        s.set_request_uri("/nextcloud/index.php/login");
        EXPECT_EQ(exec_rewrite_rules(s.handle(), d), 0);
        EXPECT_EQ(s.get_request_uri(), "/nextcloud/index.php/login");
        htaccess_directives_free(d);
    }

    unlink((sub + "/index.php").c_str());
    rmdir(sub.c_str());
    unlink((root + "/runner").c_str());
    unlink((root + "/script.cgi").c_str());
    unlink((root + "/index.php").c_str());
    rmdir(root.c_str());
}

TEST_F(ExecRewriteTest, Native_PhpPathInfoPreservedForSubsequentRulesUnlessDiscarded)
{
    std::string root = mk_rw_temp_dir("lht_rw_pi3");
    ASSERT_FALSE(root.empty());
    ASSERT_TRUE(touch_rw_file(root + "/index.php"));
    ASSERT_TRUE(touch_rw_file(root + "/script.cgi"));
    ASSERT_TRUE(touch_rw_file(root + "/runner"));

    /* 1. Nonterminal rewrite to index.php without [DPI] keeps PATH_INFO visible to rule 2 */
    {
        auto *d = parse("RewriteEngine On\n"
                        "RewriteRule . index.php [PT,E=PATH_INFO:$1]\n"
                        "RewriteRule ^index\\.php/login$ /special.php [L]\n");
        ASSERT_NE(d, nullptr);
        MockSession s;
        s.set_doc_root(root);
        s.set_suffix_mime("php", "application/x-httpd-php");
        s.set_request_uri("/index.php/login");
        EXPECT_EQ(exec_rewrite_rules(s.handle(), d), 1);
        EXPECT_EQ(s.get_internal_uri(), "/special.php");
        htaccess_directives_free(d);
    }

    /* 2. Target changed away from index.php, then back to index.php:
     *    - With [DPI]: rule 2 matches ^/other\.php$ and final URI is /index.php.
     *    - Without [DPI]: PATH_INFO remains visible for rule-2 matching (^/other\.php/login$),
     *      yet final_preserve_ok is sticky-false so final URI is still /index.php. */
    {
        auto *d_dpi = parse("RewriteEngine On\n"
                            "RewriteRule ^index\\.php/login$ /other.php [DPI]\n"
                            "RewriteRule ^/other\\.php$ /index.php [L]\n");
        ASSERT_NE(d_dpi, nullptr);
        MockSession s_dpi;
        s_dpi.set_doc_root(root);
        s_dpi.set_suffix_mime("php", "application/x-httpd-php");
        s_dpi.set_request_uri("/index.php/login");
        EXPECT_EQ(exec_rewrite_rules(s_dpi.handle(), d_dpi), 1);
        EXPECT_EQ(s_dpi.get_internal_uri(), "/index.php");
        htaccess_directives_free(d_dpi);

        auto *d_nodpi = parse("RewriteEngine On\n"
                              "RewriteRule ^index\\.php/login$ /other.php\n"
                              "RewriteRule ^/other\\.php/login$ /index.php [L]\n");
        ASSERT_NE(d_nodpi, nullptr);
        MockSession s_nodpi;
        s_nodpi.set_doc_root(root);
        s_nodpi.set_suffix_mime("php", "application/x-httpd-php");
        s_nodpi.set_request_uri("/index.php/login");
        EXPECT_EQ(exec_rewrite_rules(s_nodpi.handle(), d_nodpi), 1);
        EXPECT_EQ(s_nodpi.get_internal_uri(), "/index.php");
        htaccess_directives_free(d_nodpi);

        /* Non-[DPI] intermediate rewrite to handler.php exposes handler.php/login to rule 2,
         * and trailing-slash target "/handler/" concatenates verbatim to "/handler//login"
         * (Apache mod_rewrite parity). */
        auto *d_chain = parse("RewriteEngine On\n"
                              "RewriteRule ^index\\.php/login$ handler.php\n"
                              "RewriteRule ^handler\\.php/login$ /routed.php [L]\n");
        ASSERT_NE(d_chain, nullptr);
        MockSession s_chain;
        s_chain.set_doc_root(root);
        s_chain.set_suffix_mime("php", "application/x-httpd-php");
        s_chain.set_request_uri("/index.php/login");
        EXPECT_EQ(exec_rewrite_rules(s_chain.handle(), d_chain), 1);
        EXPECT_EQ(s_chain.get_internal_uri(), "/routed.php");
        htaccess_directives_free(d_chain);

        auto *d_slash = parse("RewriteEngine On\n"
                              "RewriteRule ^index\\.php/login$ /handler/\n"
                              "RewriteRule ^/handler//login$ /home.php [L]\n");
        ASSERT_NE(d_slash, nullptr);
        MockSession s_slash;
        s_slash.set_doc_root(root);
        s_slash.set_suffix_mime("php", "application/x-httpd-php");
        s_slash.set_request_uri("/index.php/login");
        EXPECT_EQ(exec_rewrite_rules(s_slash.handle(), d_slash), 1);
        EXPECT_EQ(s_slash.get_internal_uri(), "/home.php");
        htaccess_directives_free(d_slash);

        /* Apache RULEFLAG_NOSUB parity: `-` with [DPI] does NOT clear pending PATH_INFO. */
        auto *d_nosub_dpi = parse("RewriteEngine On\n"
                                  "RewriteRule ^index\\.php/login$ /other.php\n"
                                  "RewriteRule . - [DPI,E=TOUCHED:1]\n"
                                  "RewriteRule ^/other\\.php/login$ /blocked.php [F,L]\n");
        ASSERT_NE(d_nosub_dpi, nullptr);
        MockSession s_nosub;
        s_nosub.set_doc_root(root);
        s_nosub.set_suffix_mime("php", "application/x-httpd-php");
        s_nosub.set_request_uri("/index.php/login");
        EXPECT_EQ(exec_rewrite_rules(s_nosub.handle(), d_nosub_dpi), 403);
        EXPECT_EQ(s_nosub.get_status_code(), 403);
        htaccess_directives_free(d_nosub_dpi);

        /* Non-PHP script handler (.cgi suffix & extensionless CGI context) and %{PATH_INFO}
         * variable retention across non-[DPI] vs [DPI] substitutions. */
        auto *d_cgi = parse("RewriteEngine On\n"
                            "RewriteRule ^script\\.cgi/extra$ /handler.cgi\n"
                            "RewriteCond %{PATH_INFO} ^/extra$\n"
                            "RewriteRule ^/handler\\.cgi/extra$ /cgi-dest [L]\n");
        ASSERT_NE(d_cgi, nullptr);
        MockSession s_cgi;
        s_cgi.set_doc_root(root);
        s_cgi.set_suffix_mime("cgi", "application/x-httpd-cgi");
        s_cgi.set_request_uri("/script.cgi/extra");
        EXPECT_EQ(exec_rewrite_rules(s_cgi.handle(), d_cgi), 1);
        EXPECT_EQ(s_cgi.get_internal_uri(), "/cgi-dest");
        htaccess_directives_free(d_cgi);

        auto *d_extless_cgi = parse("RewriteEngine On\n"
                                    "RewriteRule ^runner/extra$ /other [DPI]\n"
                                    "RewriteCond %{PATH_INFO} ^$\n"
                                    "RewriteRule ^/other$ /extless-ok [L]\n");
        ASSERT_NE(d_extless_cgi, nullptr);
        MockSession s_extless;
        s_extless.set_doc_root(root);
        s_extless.set_req_handler_type("cgi");
        s_extless.set_request_uri("/runner/extra");
        EXPECT_EQ(exec_rewrite_rules(s_extless.handle(), d_extless_cgi), 1);
        EXPECT_EQ(s_extless.get_internal_uri(), "/extless-ok");
        htaccess_directives_free(d_extless_cgi);
    }

    /* 3. Unmatched [DPI] rule in same group does NOT strip PATH_INFO on matching non-DPI rule */
    {
        auto *d = parse("RewriteEngine On\n"
                        "RewriteRule ^never-matches$ /index.php [DPI,L]\n"
                        "RewriteRule . index.php [PT,E=PATH_INFO:$1]\n");
        ASSERT_NE(d, nullptr);
        MockSession s;
        s.set_doc_root(root);
        s.set_suffix_mime("php", "application/x-httpd-php");
        s.set_request_uri("/index.php/login");
        EXPECT_EQ(exec_rewrite_rules(s.handle(), d), 0);
        EXPECT_EQ(s.get_request_uri(), "/index.php/login");
        htaccess_directives_free(d);
    }

    /* 4. Literal '?' (%3F) inside PATH_INFO preserved for BOTH empty and non-empty query strings */
    {
        auto *d = parse("RewriteEngine On\n"
                        "RewriteRule . /index.php [L]\n");
        ASSERT_NE(d, nullptr);

        MockSession s_empty;
        s_empty.set_doc_root(root);
        s_empty.set_suffix_mime("php", "application/x-httpd-php");
        s_empty.set_request_uri("/index.php/foo?bar");
        EXPECT_EQ(exec_rewrite_rules(s_empty.handle(), d), 0);
        EXPECT_EQ(s_empty.get_request_uri(), "/index.php/foo?bar");

        MockSession s_q;
        s_q.set_doc_root(root);
        s_q.set_suffix_mime("php", "application/x-httpd-php");
        s_q.set_request_uri("/index.php/foo?bar");
        s_q.set_query_string("x=1");
        EXPECT_EQ(exec_rewrite_rules(s_q.handle(), d), 0);
        EXPECT_EQ(s_q.get_request_uri(), "/index.php/foo?bar");
        int qlen = 0;
        const char *q = lsi_session_get_query_string(s_q.handle(), &qlen);
        ASSERT_NE(q, nullptr);
        EXPECT_EQ(std::string(q, static_cast<size_t>(qlen)), "x=1");

        /* Explicit substitution with identical query string (?x=1) preserves PATH_INFO */
        auto *d_same_q = parse("RewriteEngine On\nRewriteRule . /index.php?x=1 [L]\n");
        ASSERT_NE(d_same_q, nullptr);
        MockSession s_same_q;
        s_same_q.set_doc_root(root);
        s_same_q.set_suffix_mime("php", "application/x-httpd-php");
        s_same_q.set_request_uri("/index.php/login");
        s_same_q.set_query_string("x=1");
        EXPECT_EQ(exec_rewrite_rules(s_same_q.handle(), d_same_q), 0);
        EXPECT_EQ(s_same_q.get_request_uri(), "/index.php/login");
        htaccess_directives_free(d_same_q);

        /* 5. Unchanged 10KB query string preserved end-to-end without 2KB/8KB truncation */
        std::string long_qs(10240, 'q');
        MockSession s_long;
        s_long.set_doc_root(root);
        s_long.set_suffix_mime("php", "application/x-httpd-php");
        s_long.set_request_uri("/index.php/login");
        s_long.set_query_string(long_qs);
        EXPECT_EQ(exec_rewrite_rules(s_long.handle(), d), 0);
        EXPECT_EQ(s_long.get_request_uri(), "/index.php/login");
        int lqlen = 0;
        const char *lq = lsi_session_get_query_string(s_long.handle(), &lqlen);
        ASSERT_NE(lq, nullptr);
        EXPECT_EQ(std::string(lq, static_cast<size_t>(lqlen)), long_qs);

        /* Under OLS 8KB set_uri_qs cap:
         * - Unmodified 10KB query falls back cleanly to LSI_URL_QS_NOCHANGE without truncation.
         * - Modified >8KB query fails atomically (rule skipped, no silent 2047B truncation). */
        auto *ddpi = parse("RewriteEngine On\nRewriteRule . /index.php [DPI,L]\n");
        ASSERT_NE(ddpi, nullptr);
        s_long.set_max_set_uri_qs_len(8192);
        EXPECT_EQ(exec_rewrite_rules(s_long.handle(), ddpi), 1);
        EXPECT_EQ(s_long.get_internal_uri(), "/index.php");
        lq = lsi_session_get_query_string(s_long.handle(), &lqlen);
        ASSERT_NE(lq, nullptr);
        EXPECT_EQ(std::string(lq, static_cast<size_t>(lqlen)), long_qs);
        htaccess_directives_free(ddpi);

        auto *dqsa_over = parse("RewriteEngine On\n"
                                "RewriteRule ^/index\\.php/login$ /target.php?extra=1 "
                                "[QSA,E=AUTH:1,T=text/plain,L]\n"
                                "RewriteCond %{QUERY_STRING} ^extra=1&\n"
                                "RewriteRule . /desynced.php [L]\n"
                                "RewriteRule ^/index\\.php/login$ /fallback-clean.php [DPI,L]\n");
        ASSERT_NE(dqsa_over, nullptr);
        MockSession s_over;
        s_over.set_doc_root(root);
        s_over.set_suffix_mime("php", "application/x-httpd-php");
        s_over.set_request_uri("/index.php/login");
        s_over.set_query_string(long_qs);
        s_over.set_max_set_uri_qs_len(8192);
        EXPECT_EQ(exec_rewrite_rules(s_over.handle(), dqsa_over), 1);
        EXPECT_EQ(s_over.get_internal_uri(), "/fallback-clean.php");
        EXPECT_FALSE(s_over.has_env_var("AUTH"));
        htaccess_directives_free(dqsa_over);

        htaccess_directives_free(d);
    }

    /* 6. Apache long spelling [discardpath] works in native exec & normalizes to [DPI] */
    {
        auto *d = parse("RewriteEngine On\n"
                        "RewriteRule . /index.php [L, discardpath]\n"
                        "RewriteRule ^ok$ /ok [E=KEY:discardpath,L]\n");
        ASSERT_NE(d, nullptr);

        int len = 0;
        char *text = rebuild_rewrite_text(d, &len);
        ASSERT_NE(text, nullptr);
        std::string rebuilt(text, static_cast<size_t>(len));
        EXPECT_NE(rebuilt.find("[L,DPI]"), std::string::npos) << rebuilt;
        EXPECT_NE(rebuilt.find("[E=KEY:discardpath,L]"), std::string::npos) << rebuilt;
        free(text);

        MockSession s;
        s.set_doc_root(root);
        s.set_suffix_mime("php", "application/x-httpd-php");
        s.set_request_uri("/index.php/login");
        EXPECT_EQ(exec_rewrite_rules(s.handle(), d), 1);
        EXPECT_EQ(s.get_internal_uri(), "/index.php");
        htaccess_directives_free(d);
    }

    /* 7. Oversized query string (> RW_QS_MAX_ALLOC 131072B) or URI (>= 4096B) fails closed (414)
     * instead of returning 0 and bypassing [F] security rules! */
    {
        auto *d_forbid = parse("RewriteEngine On\n"
                               "RewriteRule ^admin - [F,L]\n");
        ASSERT_NE(d_forbid, nullptr);

        MockSession s_qs_mid;
        s_qs_mid.set_doc_root(root);
        s_qs_mid.set_request_uri("/admin/secret");
        s_qs_mid.set_query_string(std::string(70000, 'q'));
        EXPECT_EQ(exec_rewrite_rules(s_qs_mid.handle(), d_forbid), 403);

        MockSession s_qs_huge;
        s_qs_huge.set_doc_root(root);
        s_qs_huge.set_request_uri("/admin/secret");
        s_qs_huge.set_query_string(std::string(140000, 'q'));
        EXPECT_EQ(exec_rewrite_rules(s_qs_huge.handle(), d_forbid), 414);

        MockSession s_uri;
        s_uri.set_doc_root(root);
        s_uri.set_request_uri("/admin/" + std::string(4100, 'u'));
        EXPECT_EQ(exec_rewrite_rules(s_uri.handle(), d_forbid), 414);

        /* 8. Patched OLS rewrite compile failure OR negative execution return fails closed (500)
         *    instead of skipping a security rule group */
        rewrite_cache_cleanup();
        mock_lsiapi::set_rewrite_extensions_mode(1, true, -1);
        MockSession s_compile_fail;
        s_compile_fail.set_doc_root(root);
        s_compile_fail.set_request_uri("/admin/secret");
        EXPECT_EQ(exec_rewrite_rules(s_compile_fail.handle(), d_forbid), 500);
        EXPECT_EQ(s_compile_fail.get_status_code(), 500);

        rewrite_cache_cleanup();
        mock_lsiapi::set_rewrite_extensions_mode(1, false, -1);
        MockSession s_exec_fail;
        s_exec_fail.set_doc_root(root);
        s_exec_fail.set_request_uri("/admin/secret");
        EXPECT_EQ(exec_rewrite_rules(s_exec_fail.handle(), d_forbid), 500);
        EXPECT_EQ(s_exec_fail.get_status_code(), 500);

        /* 9. Distinct rule/condition boundary structures with identical raw field sequences
         *    NEVER share a cached rewrite handle across virtual hosts */
        rewrite_cache_cleanup();
        mock_lsiapi::reset_global_state();
        mock_lsiapi::set_rewrite_extensions_mode(1, false, 0);
        auto *d_grp_a = parse("RewriteEngine On\n"
                              "RewriteCond ^b$ /y [NC]\n"
                              "RewriteRule ^a$ /x [F]\n"
                              "RewriteRule ^c$ /z [NC]\n");
        auto *d_grp_b = parse("RewriteEngine On\n"
                              "RewriteRule ^a$ /x [F]\n"
                              "RewriteCond ^c$ /z [NC]\n"
                              "RewriteRule ^b$ /y [NC]\n");
        ASSERT_NE(d_grp_a, nullptr);
        ASSERT_NE(d_grp_b, nullptr);
        MockSession s_ga, s_gb;
        s_ga.set_doc_root(root);
        s_ga.set_request_uri("/probe");
        s_gb.set_doc_root(root);
        s_gb.set_request_uri("/probe");
        EXPECT_EQ(exec_rewrite_rules(s_ga.handle(), d_grp_a), 0);
        EXPECT_EQ(mock_lsiapi::get_rewrite_parse_calls(), 1);
        EXPECT_EQ(exec_rewrite_rules(s_gb.handle(), d_grp_b), 0);
        EXPECT_EQ(mock_lsiapi::get_rewrite_parse_calls(), 2);
        htaccess_directives_free(d_grp_a);
        htaccess_directives_free(d_grp_b);

        rewrite_cache_cleanup();
        mock_lsiapi::set_rewrite_extensions_mode(0, false, -1);

        htaccess_directives_free(d_forbid);
    }

    unlink((root + "/runner").c_str());
    unlink((root + "/script.cgi").c_str());
    unlink((root + "/index.php").c_str());
    rmdir(root.c_str());
}
