/**
 * test_v3_apache_conformance.cpp - Unit tests for LiteHTTPD v2.10.0 Phase 1
 *
 * Covers the five Apache 2.4 conformance additions:
 *   1. Require expr / Require not expr (3-state semantics, REMOTE_USER, deep-copy)
 *   2. <RequireNone> container (including AUTHZ_DENIED_NO_USER -> NEUTRAL folding)
 *   3. AuthGroupFile + Require group + generalized auth file confinement
 *      (doc_root, validated HTACCESS_VHROOT, validated LITEHTTPD_AUTH_ALLOWED_DIRS,
 *      SetEnv spoofing rejection, symlink escape rejection, 32-slot cache & invalidation)
 *   4. RedirectPermanent / RedirectTemp (301/302, suffix/query preservation, exact spelling)
 *   5. AllowOverrideList (union with AllowOverride, exact spelling, fail-closed invalid/overflow,
 *      anti-fail-open for <RequireAll>/<RequireNone>/<RequireAny>, dirwalk trace)
 */
#include <gtest/gtest.h>
#include "mock_lsiapi.h"

#include <cstdlib>
#include <cstring>
#include <fstream>
#include <string>
#include <sys/stat.h>
#include <unistd.h>

extern "C" {
#include "htaccess_cache.h"
#include "htaccess_directive.h"
#include "htaccess_dirwalker.h"
#include "htaccess_exec_auth.h"
#include "htaccess_exec_redirect.h"
#include "htaccess_exec_require.h"
#include "htaccess_parser.h"
#include "htaccess_printer.h"
}

namespace {

static const char *kAlicePassHash = "{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g="; /* password */
/* Basic YWxpY2U6cGFzc3dvcmQ=  -> alice:password */
static const char *kAliceAuth = "Basic YWxpY2U6cGFzc3dvcmQ=";
/* Basic Ym9iOnBhc3N3b3Jk      -> bob:password */
static const char *kBobAuth = "Basic Ym9iOnBhc3N3b3Jk";

class ScopedTmpTree {
  public:
    ScopedTmpTree()
    {
        char tmpl[] = "/tmp/lht_v3_XXXXXX";
        char *d = mkdtemp(tmpl);
        EXPECT_NE(d, nullptr);
        root_ = d ? d : "";
    }

    ~ScopedTmpTree()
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

class ScopedEnvVar {
  public:
    ScopedEnvVar(const char *name, const char *val) : name_(name)
    {
        const char *old = getenv(name);
        if (old) {
            had_old_ = true;
            old_val_ = old;
        }
        if (val)
            setenv(name, val, 1);
        else
            unsetenv(name);
    }

    ~ScopedEnvVar()
    {
        if (had_old_)
            setenv(name_.c_str(), old_val_.c_str(), 1);
        else
            unsetenv(name_.c_str());
    }

  private:
    std::string name_;
    bool had_old_ = false;
    std::string old_val_;
};

static htaccess_directive_t *parse_str(const std::string &s)
{
    return htaccess_parse(s.c_str(), s.size(), "v3_test.htaccess");
}

} /* namespace */

/* ================================================================== */
/*  1. Require expr / Require not expr                                 */
/* ================================================================== */

TEST(V3RequireExpr, PositiveAndNegatedThreeStateSemantics)
{
    const std::string src = "Require expr %{REQUEST_METHOD} == 'GET'\n";
    auto *dirs = parse_str(src);
    ASSERT_NE(dirs, nullptr);
    EXPECT_EQ(dirs->type, DIR_REQUIRE_EXPR);
    EXPECT_EQ(dirs->data.require_expr.negated, 0);

    /* Printer round-trip */
    char *printed = htaccess_print(dirs);
    ASSERT_NE(printed, nullptr);
    EXPECT_NE(strstr(printed, "Require expr %{REQUEST_METHOD} == 'GET'"), nullptr);
    free(printed);

    /* Match -> 200 */
    MockSession s_get;
    s_get.set_method("GET");
    EXPECT_EQ(exec_require_with_auth(s_get.handle(), dirs, "127.0.0.1", nullptr, nullptr), LSI_OK);

    /* Non-match -> 403 */
    MockSession s_post;
    s_post.set_method("POST");
    EXPECT_EQ(exec_require_with_auth(s_post.handle(), dirs, "127.0.0.1", nullptr, nullptr),
              LSI_ERROR);
    EXPECT_EQ(s_post.get_status_code(), 403);
    htaccess_directives_free(dirs);

    /* Standalone Require not expr must NEVER grant alone (NEUTRAL -> 403) */
    auto *not_only = parse_str("Require not expr %{REQUEST_METHOD} == 'POST'\n");
    ASSERT_NE(not_only, nullptr);
    EXPECT_EQ(not_only->type, DIR_REQUIRE_EXPR);
    EXPECT_EQ(not_only->data.require_expr.negated, 1);
    MockSession s_standalone;
    s_standalone.set_method("GET");
    EXPECT_EQ(
        exec_require_with_auth(s_standalone.handle(), not_only, "127.0.0.1", nullptr, nullptr),
        LSI_ERROR);
    EXPECT_EQ(s_standalone.get_status_code(), 403);
    htaccess_directives_free(not_only);

    /* Inside <RequireAll> with Require all granted: match -> 403, nomatch -> 200 */
    auto *combo = parse_str("<RequireAll>\n"
                            "  Require all granted\n"
                            "  Require not expr %{HTTP_USER_AGENT} =~ /BadBot/i\n"
                            "</RequireAll>\n");
    ASSERT_NE(combo, nullptr);

    MockSession s_ok;
    s_ok.add_request_header("User-Agent", "Mozilla/5.0");
    EXPECT_EQ(exec_require_with_auth(s_ok.handle(), combo, "127.0.0.1", nullptr, nullptr), LSI_OK);

    MockSession s_bot;
    s_bot.add_request_header("User-Agent", "SuperBadBot/2.0");
    EXPECT_EQ(exec_require_with_auth(s_bot.handle(), combo, "127.0.0.1", nullptr, nullptr),
              LSI_ERROR);
    EXPECT_EQ(s_bot.get_status_code(), 403);
    htaccess_directives_free(combo);
}

TEST(V3RequireExpr, MalformedExprFailsClosedEvenInsideRequireAll)
{
    auto *dirs = parse_str("<RequireAll>\n"
                           "  Require all granted\n"
                           "  Require expr %{REQUEST_METHOD} ==\n"
                           "</RequireAll>\n");
    ASSERT_NE(dirs, nullptr);
    ASSERT_EQ(dirs->type, DIR_REQUIRE_ALL_OPEN);
    ASSERT_NE(dirs->data.require_container.children, nullptr);
    ASSERT_NE(dirs->data.require_container.children->next, nullptr);
    EXPECT_EQ(dirs->data.require_container.children->next->type, DIR_REQUIRE_INVALID);

    MockSession s;
    EXPECT_EQ(exec_require_with_auth(s.handle(), dirs, "127.0.0.1", nullptr, nullptr), LSI_ERROR);
    EXPECT_EQ(s.get_status_code(), 403);
    htaccess_directives_free(dirs);
}

TEST(V3RequireExpr, DirwalkDeepCopyAndCacheHitWorkCleanly)
{
    ScopedTmpTree tree;
    tree.write_file(".htaccess", "Require expr %{REQUEST_METHOD} == 'GET'\n");

    htaccess_cache_init(64);
    MockSession s1;
    s1.set_doc_root(tree.root());
    s1.set_method("GET");

    int err = 0;
    auto *d1 = htaccess_dirwalk_ex(s1.handle(), tree.root().c_str(), tree.root().c_str(), &err);
    ASSERT_EQ(err, 0);
    ASSERT_NE(d1, nullptr);
    EXPECT_EQ(exec_require_with_auth(s1.handle(), d1, "127.0.0.1", nullptr, nullptr), LSI_OK);
    htaccess_directives_free(d1);

    /* Second walk hits cache and deep-copies expr AST via expr_clone() */
    MockSession s2;
    s2.set_doc_root(tree.root());
    s2.set_method("POST");
    auto *d2 = htaccess_dirwalk_ex(s2.handle(), tree.root().c_str(), tree.root().c_str(), &err);
    ASSERT_EQ(err, 0);
    ASSERT_NE(d2, nullptr);
    EXPECT_EQ(exec_require_with_auth(s2.handle(), d2, "127.0.0.1", nullptr, nullptr), LSI_ERROR);
    EXPECT_EQ(s2.get_status_code(), 403);
    htaccess_directives_free(d2);
    htaccess_cache_destroy();
}

/* ================================================================== */
/*  2. <RequireNone> container                                         */
/* ================================================================== */

TEST(V3RequireNone, StandaloneNeutralAndNestedAuthFolding)
{
    ScopedTmpTree tree;
    std::string htpasswd = tree.write_file(".htpasswd", std::string("alice:") + kAlicePassHash +
                                                            "\nbob:" + kAlicePassHash + "\n");
    auth_cache_clear();

    /* Standalone <RequireNone> returns NEUTRAL -> 403 (never grants alone) */
    auto *alone = parse_str("<RequireNone>\n  Require ip 10.0.0.1\n</RequireNone>\n");
    ASSERT_NE(alone, nullptr);
    EXPECT_EQ(alone->type, DIR_REQUIRE_NONE_OPEN);
    char *printed = htaccess_print(alone);
    ASSERT_NE(printed, nullptr);
    EXPECT_NE(strstr(printed, "<RequireNone>"), nullptr);
    EXPECT_NE(strstr(printed, "</RequireNone>"), nullptr);
    free(printed);
    MockSession s_alone;
    EXPECT_EQ(exec_require_with_auth(s_alone.handle(), alone, "192.168.1.5", nullptr, nullptr),
              LSI_ERROR);
    EXPECT_EQ(s_alone.get_status_code(), 403);
    htaccess_directives_free(alone);

    /* <RequireAll> + Require all granted + <RequireNone><Require valid-user>:
     * Anonymous gets 200 (DENIED_NO_USER folded to NEUTRAL, NO 401!);
     * Authenticated user gets 403! (Matches live Apache 2.4 probe.) */
    std::string fold_src = "AuthType Basic\n"
                           "AuthName \"Test\"\n"
                           "AuthUserFile " +
                           htpasswd +
                           "\n"
                           "<RequireAll>\n"
                           "  Require all granted\n"
                           "  <RequireNone>\n"
                           "    Require valid-user\n"
                           "  </RequireNone>\n"
                           "</RequireAll>\n";
    auto *fold_dirs = parse_str(fold_src);
    ASSERT_NE(fold_dirs, nullptr);

    MockSession s_anon;
    s_anon.set_doc_root(tree.root());
    EXPECT_EQ(exec_require_with_auth(s_anon.handle(), fold_dirs, "127.0.0.1", nullptr, nullptr),
              LSI_OK);

    MockSession s_auth;
    s_auth.set_doc_root(tree.root());
    s_auth.set_auth_header(kAliceAuth);
    EXPECT_EQ(exec_require_with_auth(s_auth.handle(), fold_dirs, "127.0.0.1", nullptr, nullptr),
              LSI_ERROR);
    EXPECT_EQ(s_auth.get_status_code(), 403);
    htaccess_directives_free(fold_dirs);

    /* <RequireAll><Require valid-user><RequireNone><Require user bob></RequireNone></RequireAll>
     * Anon -> 401; alice -> 200; bob -> 403 */
    std::string excl_src = "AuthType Basic\n"
                           "AuthName \"Staff\"\n"
                           "AuthUserFile " +
                           htpasswd +
                           "\n"
                           "<RequireAll>\n"
                           "  Require valid-user\n"
                           "  <RequireNone>\n"
                           "    Require user bob\n"
                           "  </RequireNone>\n"
                           "</RequireAll>\n";
    auto *excl_dirs = parse_str(excl_src);
    ASSERT_NE(excl_dirs, nullptr);

    MockSession s_ex_anon;
    s_ex_anon.set_doc_root(tree.root());
    int auth_failed = 0;
    EXPECT_EQ(
        exec_require_with_auth(s_ex_anon.handle(), excl_dirs, "127.0.0.1", nullptr, &auth_failed),
        LSI_ERROR);
    EXPECT_EQ(s_ex_anon.get_status_code(), 401);
    EXPECT_EQ(auth_failed, 1);

    MockSession s_ex_alice;
    s_ex_alice.set_doc_root(tree.root());
    s_ex_alice.set_auth_header(kAliceAuth);
    EXPECT_EQ(exec_require_with_auth(s_ex_alice.handle(), excl_dirs, "127.0.0.1", nullptr, nullptr),
              LSI_OK);

    MockSession s_ex_bob;
    s_ex_bob.set_doc_root(tree.root());
    s_ex_bob.set_auth_header(kBobAuth);
    EXPECT_EQ(exec_require_with_auth(s_ex_bob.handle(), excl_dirs, "127.0.0.1", nullptr, nullptr),
              LSI_ERROR);
    EXPECT_EQ(s_ex_bob.get_status_code(), 403);
    htaccess_directives_free(excl_dirs);
}

/* ================================================================== */
/*  3. AuthGroupFile + Require group + Confinement                     */
/* ================================================================== */

TEST(V3AuthGroupFile, GroupMatchingContinuationsAnon401AndMissing500)
{
    ScopedTmpTree tree;
    std::string htpasswd = tree.write_file(".htpasswd", std::string("alice:") + kAlicePassHash +
                                                            "\nbob:" + kAlicePassHash + "\n");
    std::string htgroups = tree.write_file(".htgroups", "# comment line\n"
                                                        "admins: root \\\n"
                                                        "  alice\n"
                                                        "viewers: bob\n");
    auth_cache_clear();
    auth_group_cache_clear();

    std::string src = "AuthType Basic\n"
                      "AuthName \"Ops\"\n"
                      "AuthUserFile " +
                      htpasswd +
                      "\n"
                      "AuthGroupFile " +
                      htgroups +
                      "\n"
                      "Require group admins\n";
    auto *dirs = parse_str(src);
    ASSERT_NE(dirs, nullptr);

    /* Anonymous -> 401 */
    MockSession s_anon;
    s_anon.set_doc_root(tree.root());
    EXPECT_EQ(exec_require_with_auth(s_anon.handle(), dirs, "127.0.0.1", nullptr, nullptr),
              LSI_ERROR);
    EXPECT_EQ(s_anon.get_status_code(), 401);

    /* alice (in admins via backslash continuation) -> 200 + REMOTE_USER set */
    MockSession s_alice;
    s_alice.set_doc_root(tree.root());
    s_alice.set_auth_header(kAliceAuth);
    EXPECT_EQ(exec_require_with_auth(s_alice.handle(), dirs, "127.0.0.1", nullptr, nullptr),
              LSI_OK);
    EXPECT_EQ(s_alice.get_env_var("REMOTE_USER"), "alice");

    /* bob (not in admins) -> 403 */
    MockSession s_bob;
    s_bob.set_doc_root(tree.root());
    s_bob.set_auth_header(kBobAuth);
    EXPECT_EQ(exec_require_with_auth(s_bob.handle(), dirs, "127.0.0.1", nullptr, nullptr),
              LSI_ERROR);
    EXPECT_EQ(s_bob.get_status_code(), 403);

    /* Update group file to add bob -> cache invalidates automatically */
    tree.write_file(".htgroups", "admins: alice bob\n");
    MockSession s_bob2;
    s_bob2.set_doc_root(tree.root());
    s_bob2.set_auth_header(kBobAuth);
    EXPECT_EQ(exec_require_with_auth(s_bob2.handle(), dirs, "127.0.0.1", nullptr, nullptr), LSI_OK);
    htaccess_directives_free(dirs);

    /* Missing AuthGroupFile: anonymous STILL gets 401 (never touches file);
     * authenticated user gets 500! */
    std::string no_gf_src = "AuthType Basic\n"
                            "AuthName \"Ops\"\n"
                            "AuthUserFile " +
                            htpasswd +
                            "\n"
                            "Require group admins\n";
    auto *no_gf = parse_str(no_gf_src);
    ASSERT_NE(no_gf, nullptr);

    MockSession s_ng_anon;
    s_ng_anon.set_doc_root(tree.root());
    EXPECT_EQ(exec_require_with_auth(s_ng_anon.handle(), no_gf, "127.0.0.1", nullptr, nullptr),
              LSI_ERROR);
    EXPECT_EQ(s_ng_anon.get_status_code(), 401);

    MockSession s_ng_alice;
    s_ng_alice.set_doc_root(tree.root());
    s_ng_alice.set_auth_header(kAliceAuth);
    EXPECT_EQ(exec_require_with_auth(s_ng_alice.handle(), no_gf, "127.0.0.1", nullptr, nullptr),
              LSI_ERROR);
    EXPECT_EQ(s_ng_alice.get_status_code(), 500);
    htaccess_directives_free(no_gf);
}

TEST(V3AuthConfinement, VhrootAllowedDirsSpoofingAndSymlinkEscape)
{
    ScopedTmpTree site;
    std::string docroot = site.mkdir_rel("public_html");
    site.mkdir_rel("conf");
    std::string vh_passwd =
        site.write_file("conf/.htpasswd", std::string("alice:") + kAlicePassHash + "\n");
    std::string vh_groups = site.write_file("conf/.htgroups", "admins: alice\n");

    ScopedTmpTree external;
    std::string ext_passwd =
        external.write_file(".htpasswd", std::string("alice:") + kAlicePassHash + "\n");
    std::string ext_groups = external.write_file(".htgroups", "admins: alice\n");

    auth_cache_clear();
    auth_group_cache_clear();

    std::string vh_src = "AuthType Basic\nAuthName \"VH\"\nAuthUserFile " + vh_passwd +
                         "\nAuthGroupFile " + vh_groups + "\nRequire group admins\n";
    auto *vh_dirs = parse_str(vh_src);
    ASSERT_NE(vh_dirs, nullptr);

    /* Without HTACCESS_VHROOT, sibling conf/ outside docroot is rejected (500) */
    {
        ScopedEnvVar clr1("HTACCESS_VHROOT", nullptr);
        ScopedEnvVar clr2("LITEHTTPD_AUTH_ALLOWED_DIRS", nullptr);
        MockSession s;
        s.set_doc_root(docroot);
        s.set_auth_header(kAliceAuth);
        /* Session-level SetEnv spoofing MUST be ignored! */
        s.add_env_var("HTACCESS_VHROOT", site.root());
        s.add_env_var("LITEHTTPD_AUTH_ALLOWED_DIRS", site.root() + "/conf");
        EXPECT_EQ(exec_require_with_auth(s.handle(), vh_dirs, "127.0.0.1", nullptr, nullptr),
                  LSI_ERROR);
        EXPECT_EQ(s.get_status_code(), 500);
    }

    /* With process-level HTACCESS_VHROOT = site.root() (depth 2, parent of docroot): ALLOWED */
    {
        ScopedEnvVar vh("HTACCESS_VHROOT", site.root().c_str());
        ScopedEnvVar clr2("LITEHTTPD_AUTH_ALLOWED_DIRS", nullptr);
        MockSession s;
        s.set_doc_root(docroot);
        s.set_auth_header(kAliceAuth);
        EXPECT_EQ(exec_require_with_auth(s.handle(), vh_dirs, "127.0.0.1", nullptr, nullptr),
                  LSI_OK);
    }

    /* Shallow/denylisted HTACCESS_VHROOT="/tmp" MUST be ignored (500) */
    {
        ScopedEnvVar vh("HTACCESS_VHROOT", "/tmp");
        ScopedEnvVar clr2("LITEHTTPD_AUTH_ALLOWED_DIRS", nullptr);
        MockSession s;
        s.set_doc_root(docroot);
        s.set_auth_header(kAliceAuth);
        EXPECT_EQ(exec_require_with_auth(s.handle(), vh_dirs, "127.0.0.1", nullptr, nullptr),
                  LSI_ERROR);
        EXPECT_EQ(s.get_status_code(), 500);
    }
    htaccess_directives_free(vh_dirs);

    /* Process-level LITEHTTPD_AUTH_ALLOWED_DIRS works when valid, fails closed if ANY entry bad */
    std::string ext_src = "AuthType Basic\nAuthName \"Ext\"\nAuthUserFile " + ext_passwd +
                          "\nAuthGroupFile " + ext_groups + "\nRequire group admins\n";
    auto *ext_dirs = parse_str(ext_src);
    ASSERT_NE(ext_dirs, nullptr);

    {
        ScopedEnvVar clr1("HTACCESS_VHROOT", nullptr);
        ScopedEnvVar allow("LITEHTTPD_AUTH_ALLOWED_DIRS", external.root().c_str());
        MockSession s;
        s.set_doc_root(docroot);
        s.set_auth_header(kAliceAuth);
        EXPECT_EQ(exec_require_with_auth(s.handle(), ext_dirs, "127.0.0.1", nullptr, nullptr),
                  LSI_OK);
    }

    /* Poisoned second entry (relative or nonexistent or '/') rejects ENTIRE allowlist! */
    {
        ScopedEnvVar clr1("HTACCESS_VHROOT", nullptr);
        std::string poisoned = external.root() + ":/nonexistent_lht_v3_dir";
        ScopedEnvVar allow("LITEHTTPD_AUTH_ALLOWED_DIRS", poisoned.c_str());
        MockSession s;
        s.set_doc_root(docroot);
        s.set_auth_header(kAliceAuth);
        EXPECT_EQ(exec_require_with_auth(s.handle(), ext_dirs, "127.0.0.1", nullptr, nullptr),
                  LSI_ERROR);
        EXPECT_EQ(s.get_status_code(), 500);
    }
    htaccess_directives_free(ext_dirs);

    /* Symlink inside docroot pointing outside docroot MUST be rejected */
    std::string link_path = docroot + "/escape.htpasswd";
    ASSERT_EQ(symlink(ext_passwd.c_str(), link_path.c_str()), 0);
    std::string sym_src =
        "AuthType Basic\nAuthName \"Sym\"\nAuthUserFile " + link_path + "\nRequire valid-user\n";
    auto *sym_dirs = parse_str(sym_src);
    ASSERT_NE(sym_dirs, nullptr);
    {
        ScopedEnvVar clr1("HTACCESS_VHROOT", nullptr);
        ScopedEnvVar clr2("LITEHTTPD_AUTH_ALLOWED_DIRS", nullptr);
        MockSession s;
        s.set_doc_root(docroot);
        s.set_auth_header(kAliceAuth);
        EXPECT_EQ(exec_require_with_auth(s.handle(), sym_dirs, "127.0.0.1", nullptr, nullptr),
                  LSI_ERROR);
        EXPECT_EQ(s.get_status_code(), 500);
    }
    htaccess_directives_free(sym_dirs);
}

/* ================================================================== */
/*  4. RedirectPermanent / RedirectTemp                                */
/* ================================================================== */

TEST(V3RedirectAliases, PermanentAndTempPreserveSuffixQueryAndSpelling)
{
    auto *dirs = parse_str("RedirectPermanent /old /new\n"
                           "RedirectTemp /tmp /dst\n");
    ASSERT_NE(dirs, nullptr);
    ASSERT_NE(dirs->next, nullptr);

    EXPECT_EQ(dirs->type, DIR_REDIRECT);
    EXPECT_EQ(dirs->data.redirect.status_code, 301);
    EXPECT_STREQ(dirs->directive_name, "RedirectPermanent");

    EXPECT_EQ(dirs->next->type, DIR_REDIRECT);
    EXPECT_EQ(dirs->next->data.redirect.status_code, 302);
    EXPECT_STREQ(dirs->next->directive_name, "RedirectTemp");

    char *printed = htaccess_print(dirs);
    ASSERT_NE(printed, nullptr);
    EXPECT_NE(strstr(printed, "RedirectPermanent /old /new"), nullptr);
    EXPECT_NE(strstr(printed, "RedirectTemp /tmp /dst"), nullptr);
    free(printed);

    /* Prefix suffix + query string preservation */
    MockSession s1;
    s1.set_request_uri("/old/sub/page");
    s1.set_query_string("k=1&v=2");
    EXPECT_EQ(exec_redirect(s1.handle(), dirs), 1);
    EXPECT_EQ(s1.get_status_code(), 301);
    EXPECT_EQ(s1.get_response_header("Location"), "/new/sub/page?k=1&v=2");

    MockSession s2;
    s2.set_request_uri("/tmp/item");
    EXPECT_EQ(exec_redirect(s2.handle(), dirs->next), 1);
    EXPECT_EQ(s2.get_status_code(), 302);
    EXPECT_EQ(s2.get_response_header("Location"), "/dst/item");

    htaccess_directives_free(dirs);
}

/* ================================================================== */
/*  5. AllowOverrideList + anti-fail-open + dirwalk trace              */
/* ================================================================== */

TEST(V3AllowOverrideList, UnionExactSpellingFailClosedAndTrace)
{
    ScopedTmpTree tree;
    std::string sub = tree.mkdir_rel("sub");
    tree.write_file(".htaccess", "Header set X-Root 1\n"
                                 "SetEnv FOO bar\n"
                                 "RedirectPermanent /a /b\n"
                                 "RedirectTemp /c /d\n");
    tree.write_file("sub/.htaccess", "Header set X-Root 2\n");

    htaccess_cache_init(64);

    /* Case A: AllowOverride None + AllowOverrideList Header RedirectPermanent ->
     * permits ONLY Header and RedirectPermanent, blocks SetEnv & RedirectTemp! */
    {
        MockSession s;
        s.set_doc_root(tree.root());
        s.add_env_var("HTACCESS_ALLOW_OVERRIDE", "None");
        s.add_env_var("HTACCESS_ALLOW_OVERRIDE_LIST", "Header RedirectPermanent");

        htaccess_walk_trace_t *trace =
            static_cast<htaccess_walk_trace_t *>(calloc(1, sizeof(*trace)));
        ASSERT_NE(trace, nullptr);
        int err = 0;
        auto *dirs =
            htaccess_dirwalk_traced(s.handle(), tree.root().c_str(), sub.c_str(), &err, trace);
        ASSERT_EQ(err, 0);
        ASSERT_NE(dirs, nullptr);

        int headers = 0, redir_perm = 0, redir_temp = 0, setenvs = 0;
        for (auto *d = dirs; d; d = d->next) {
            if (d->type == DIR_HEADER_SET)
                headers++;
            if (d->type == DIR_REDIRECT && d->data.redirect.status_code == 301)
                redir_perm++;
            if (d->type == DIR_REDIRECT && d->data.redirect.status_code == 302)
                redir_temp++;
            if (d->type == DIR_SETENV)
                setenvs++;
        }
        EXPECT_EQ(headers, 1);
        EXPECT_EQ(redir_perm, 1);
        EXPECT_EQ(redir_temp, 0);
        EXPECT_EQ(setenvs, 0);

        EXPECT_EQ(trace->walked_count, 2);
        EXPECT_GE(trace->shadowed_count, 1);
        EXPECT_EQ(trace->blocked_count, 2); /* SetEnv + RedirectTemp */
        free(trace);
        htaccess_directives_free(dirs);
    }

    /* Case B: Anti-fail-open — <RequireAll> with blocked Require child converts
     * into DIR_REQUIRE_ALL_DENIED (never drops or weakens constraint). */
    {
        ScopedTmpTree t2;
        t2.write_file(".htaccess", "<RequireAll>\n"
                                   "  Require all granted\n"
                                   "  Require ip 10.0.0.1\n"
                                   "</RequireAll>\n");
        MockSession s;
        s.set_doc_root(t2.root());
        s.add_env_var("HTACCESS_ALLOW_OVERRIDE", "None");
        s.add_env_var("HTACCESS_ALLOW_OVERRIDE_LIST", "RequireAll");

        int err = 0;
        auto *dirs = htaccess_dirwalk_ex(s.handle(), t2.root().c_str(), t2.root().c_str(), &err);
        ASSERT_EQ(err, 0);
        ASSERT_NE(dirs, nullptr);
        EXPECT_EQ(dirs->type, DIR_REQUIRE_ALL_DENIED);
        EXPECT_EQ(exec_require_with_auth(s.handle(), dirs, "10.0.0.1", nullptr, nullptr),
                  LSI_ERROR);
        EXPECT_EQ(s.get_status_code(), 403);
        htaccess_directives_free(dirs);
    }

    /* Case C: Overflow (>64 tokens) or invalid characters in AllowOverrideList
     * MUST fail closed (*err_out = 1, NULL). */
    {
        MockSession s;
        s.set_doc_root(tree.root());
        s.add_env_var("HTACCESS_ALLOW_OVERRIDE", "None");
        s.add_env_var("HTACCESS_ALLOW_OVERRIDE_LIST", "Header;bad$token");

        int err = 0;
        auto *dirs =
            htaccess_dirwalk_ex(s.handle(), tree.root().c_str(), tree.root().c_str(), &err);
        EXPECT_EQ(err, 1);
        EXPECT_EQ(dirs, nullptr);
    }

    htaccess_cache_destroy();
}

TEST(V3CodexReviewHardening, RedirectOverflowAndCrlfFailClosed)
{
    const char *cfg = "RedirectPermanent /old /new\n";
    auto *dirs = htaccess_parse(cfg, strlen(cfg), "test.htaccess");
    ASSERT_NE(dirs, nullptr);

    /* Matched Redirect with overly long query string MUST fail closed (414, rc=1),
     * never returning -1 to let the caller serve the underlying resource! */
    MockSession s1;
    s1.set_request_uri("/old/secret");
    std::string huge_qs(4200, 'a');
    s1.set_query_string(huge_qs);
    EXPECT_EQ(exec_redirect(s1.handle(), dirs), 1);
    EXPECT_EQ(s1.get_status_code(), 414);
    EXPECT_FALSE(s1.has_response_header("Location"));

    /* Matched Redirect with CR/LF injected via query string MUST fail closed (400, rc=1). */
    MockSession s2;
    s2.set_request_uri("/old/secret");
    s2.set_query_string("a=1\r\nX-Injected: yes");
    EXPECT_EQ(exec_redirect(s2.handle(), dirs), 1);
    EXPECT_EQ(s2.get_status_code(), 400);
    EXPECT_FALSE(s2.has_response_header("Location"));

    htaccess_directives_free(dirs);
}

TEST(V3CodexReviewHardening, RequireExprRemoteUserTriggersBasicAuth)
{
    ScopedTmpTree tree;
    std::string htpasswd = tree.write_file(".htpasswd", "alice:{SHA}5en6G6MezRroT3XKqkdPOmY/BfQ=\n"
                                                        "bob:{SHA}5en6G6MezRroT3XKqkdPOmY/BfQ=\n");
    std::string cfg = "AuthType Basic\n"
                      "AuthName \"ExprAuth\"\n"
                      "AuthUserFile " +
                      htpasswd +
                      "\n"
                      "Require expr %{REMOTE_USER} == 'alice'\n";
    auto *dirs = htaccess_parse(cfg.c_str(), cfg.size(), "test.htaccess");
    ASSERT_NE(dirs, nullptr);

    /* Anonymous -> 401 WWW-Authenticate prompt */
    {
        MockSession s;
        s.set_doc_root(tree.root());
        int auth_failed = 0;
        EXPECT_EQ(exec_require_with_auth(s.handle(), dirs, "127.0.0.1", nullptr, &auth_failed),
                  LSI_ERROR);
        EXPECT_EQ(s.get_status_code(), 401);
        EXPECT_EQ(auth_failed, 1);
    }

    /* Authenticated alice -> 200 */
    {
        MockSession s;
        s.set_doc_root(tree.root());
        s.set_auth_header("Basic YWxpY2U6c2VjcmV0");
        EXPECT_EQ(exec_require_with_auth(s.handle(), dirs, "127.0.0.1", nullptr, nullptr), LSI_OK);
    }

    /* Authenticated bob -> 403 */
    {
        MockSession s;
        s.set_doc_root(tree.root());
        s.set_auth_header("Basic Ym9iOnNlY3JldA==");
        EXPECT_EQ(exec_require_with_auth(s.handle(), dirs, "127.0.0.1", nullptr, nullptr),
                  LSI_ERROR);
        EXPECT_EQ(s.get_status_code(), 403);
    }

    htaccess_directives_free(dirs);

    /* Plain string literal 'REMOTE_USER' (no %{REMOTE_USER} variable node) must NOT
     * falsely trigger Basic Auth or 500 when AuthUserFile is omitted. */
    const char *lit_cfg = "AuthType Basic\n"
                          "AuthName \"LitOnly\"\n"
                          "Require expr 'REMOTE_USER' == 'REMOTE_USER'\n";
    auto *lit_dirs = htaccess_parse(lit_cfg, strlen(lit_cfg), "test.htaccess");
    ASSERT_NE(lit_dirs, nullptr);
    {
        MockSession s;
        EXPECT_EQ(exec_require_with_auth(s.handle(), lit_dirs, "127.0.0.1", nullptr, nullptr),
                  LSI_OK);
    }
    htaccess_directives_free(lit_dirs);
}

TEST(V3CodexReviewHardening, RedirectMatchTruncationAndOversizedUriFailClosed)
{
    /* 1. Long literal target (>4095 bytes) MUST fail closed with 414, never truncate Location */
    std::string long_dst = "/" + std::string(4200, 'x') + "\r\nX-Evil: 1";
    htaccess_directive_t dir;
    memset(&dir, 0, sizeof(dir));
    dir.type = DIR_REDIRECT_MATCH;
    dir.data.redirect.status_code = 301;
    dir.data.redirect.pattern = strdup("^/go");
    dir.value = strdup(long_dst.c_str());

    {
        MockSession s;
        s.set_request_uri("/go/now");
        EXPECT_EQ(exec_redirect_match(s.handle(), &dir), 1);
        EXPECT_EQ(s.get_status_code(), 414);
        EXPECT_FALSE(s.has_response_header("Location"));
    }

    /* 2. Oversized request URI (>=4096 bytes) MUST fail closed with 414, never return 0 bypass */
    free(dir.value);
    dir.value = strdup("/dest");
    {
        MockSession s;
        std::string huge_uri = "/go/" + std::string(4100, 'z');
        s.set_request_uri(huge_uri);
        EXPECT_EQ(exec_redirect_match(s.handle(), &dir), 1);
        EXPECT_EQ(s.get_status_code(), 414);
        EXPECT_FALSE(s.has_response_header("Location"));
    }

    free(dir.data.redirect.pattern);
    free(dir.value);
}
