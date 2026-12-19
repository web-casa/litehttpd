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
#include "htaccess_exec_files_match.h"
#include "htaccess_exec_header.h"
#include "htaccess_exec_redirect.h"
#include "htaccess_exec_require.h"
#include "htaccess_parser.h"
#include "htaccess_printer.h"
#include "htaccess_regex.h"

extern lsi_module_t MNAME;
extern int mod_htaccess_cleanup(lsi_module_t *);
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

    /* Case D: AllowOverride None + AllowOverrideList Require with parent Require ip
     * and child disallowed <RequireAll> — filtering MUST happen BEFORE merge so
     * child <RequireAll> cannot strip parent's allowed Require ip (fail-open). */
    {
        ScopedTmpTree t3;
        std::string child = t3.mkdir_rel("child");
        t3.write_file(".htaccess", "Require ip 10.0.0.0/8\n");
        t3.write_file("child/.htaccess", "<RequireAll>\n"
                                         "  Require all granted\n"
                                         "</RequireAll>\n");

        MockSession s_deny;
        s_deny.set_doc_root(t3.root());
        s_deny.add_env_var("HTACCESS_ALLOW_OVERRIDE", "None");
        s_deny.add_env_var("HTACCESS_ALLOW_OVERRIDE_LIST", "Require");

        int err = 0;
        auto *dirs = htaccess_dirwalk_ex(s_deny.handle(), t3.root().c_str(), child.c_str(), &err);
        ASSERT_EQ(err, 0);
        ASSERT_NE(dirs, nullptr);
        EXPECT_EQ(dirs->type, DIR_REQUIRE_IP);
        EXPECT_EQ(exec_require_with_auth(s_deny.handle(), dirs, "192.0.2.1", nullptr, nullptr),
                  LSI_ERROR);
        EXPECT_EQ(s_deny.get_status_code(), 403);

        MockSession s_allow;
        EXPECT_EQ(exec_require_with_auth(s_allow.handle(), dirs, "10.0.0.5", nullptr, nullptr),
                  LSI_OK);
        htaccess_directives_free(dirs);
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

/* ================================================================== */
/*  v2.14.0 D2a Apache 2.4 Compatibility Fixes (4 regressions)        */
/* ================================================================== */

TEST(V214ApacheCompat, HeaderOnsuccessSkippedOnErrorsWhileAlwaysEmitted)
{
    htaccess_directive_t hdr_onsuccess;
    memset(&hdr_onsuccess, 0, sizeof(hdr_onsuccess));
    hdr_onsuccess.type = DIR_HEADER_SET;
    hdr_onsuccess.name = strdup("X-Onsuccess");
    hdr_onsuccess.value = strdup("ok-only");

    htaccess_directive_t hdr_always;
    memset(&hdr_always, 0, sizeof(hdr_always));
    hdr_always.type = DIR_HEADER_ALWAYS_SET;
    hdr_always.name = strdup("X-Always");
    hdr_always.value = strdup("every-status");

    /* 1. On HTTP 403, plain Header set is skipped; Header always set fires */
    {
        MockSession s;
        s.set_status_code(403);
        EXPECT_EQ(exec_header(s.handle(), &hdr_onsuccess), LSI_OK);
        EXPECT_EQ(exec_header(s.handle(), &hdr_always), LSI_OK);
        EXPECT_FALSE(s.has_response_header("X-Onsuccess"));
        EXPECT_EQ(s.get_response_header("X-Always"), "every-status");
    }

    /* 2. On HTTP 200, both apply */
    {
        MockSession s;
        s.set_status_code(200);
        EXPECT_EQ(exec_header(s.handle(), &hdr_onsuccess), LSI_OK);
        EXPECT_EQ(exec_header(s.handle(), &hdr_always), LSI_OK);
        EXPECT_EQ(s.get_response_header("X-Onsuccess"), "ok-only");
        EXPECT_EQ(s.get_response_header("X-Always"), "every-status");
    }

    /* 3. On HTTP 302/301 redirect and 100, plain Header is skipped; Header always fires */
    for (int st : {100, 301, 302, 500}) {
        MockSession s;
        s.set_status_code(st);
        EXPECT_EQ(exec_header(s.handle(), &hdr_onsuccess), LSI_OK);
        EXPECT_EQ(exec_header(s.handle(), &hdr_always), LSI_OK);
        EXPECT_FALSE(s.has_response_header("X-Onsuccess")) << "status=" << st;
        EXPECT_EQ(s.get_response_header("X-Always"), "every-status") << "status=" << st;
    }

    /* 4. On HTTP 304 Not Modified and unset status (0), plain Header applies */
    for (int st : {0, 304}) {
        MockSession s;
        if (st != 0)
            s.set_status_code(st);
        EXPECT_EQ(exec_header(s.handle(), &hdr_onsuccess), LSI_OK);
        EXPECT_EQ(s.get_response_header("X-Onsuccess"), "ok-only") << "status=" << st;
    }

    free(hdr_onsuccess.name);
    free(hdr_onsuccess.value);
    free(hdr_always.name);
    free(hdr_always.value);
}

TEST(V214ApacheCompat, RedirectMatchPreservesQueryStringAndFragment)
{
    htaccess_directive_t dir;
    memset(&dir, 0, sizeof(dir));
    dir.type = DIR_REDIRECT_MATCH;
    dir.data.redirect.status_code = 302;
    dir.data.redirect.pattern = strdup("^/old/(.*)$");
    dir.value = strdup("/new/$1");

    /* 1. Preserves incoming query string */
    {
        MockSession s;
        s.set_request_uri("/old/page");
        s.set_query_string("a=1&b=2");
        EXPECT_EQ(exec_redirect_match(s.handle(), &dir), 1);
        EXPECT_EQ(s.get_status_code(), 302);
        EXPECT_EQ(s.get_response_header("Location"), "/new/page?a=1&b=2");
    }

    /* 2. Inserts query string before '#' fragment */
    free(dir.value);
    dir.value = strdup("/new/$1#sec");
    {
        MockSession s;
        s.set_request_uri("/old/doc");
        s.set_query_string("k=v");
        EXPECT_EQ(exec_redirect_match(s.handle(), &dir), 1);
        EXPECT_EQ(s.get_response_header("Location"), "/new/doc?k=v#sec");
    }

    /* 3. Does not duplicate query string when target already has '?' */
    free(dir.value);
    dir.value = strdup("/new/$1?fixed=1");
    {
        MockSession s;
        s.set_request_uri("/old/item");
        s.set_query_string("ignored=2");
        EXPECT_EQ(exec_redirect_match(s.handle(), &dir), 1);
        EXPECT_EQ(s.get_response_header("Location"), "/new/item?fixed=1");
    }

    /* 4. Normalizes protocol-relative leading slashes/backslashes (//, /\, \\, ///) */
    free(dir.data.redirect.pattern);
    free(dir.value);
    dir.data.redirect.pattern = strdup("^/bounce/(.*)$");
    dir.value = strdup("$1");
    for (const char *evil : {"//evil.com/p", "/\\evil.com/p", "\\\\evil.com/p", "///evil.com/p"}) {
        MockSession s;
        std::string uri = std::string("/bounce/") + evil;
        s.set_request_uri(uri);
        EXPECT_EQ(exec_redirect_match(s.handle(), &dir), 1);
        EXPECT_EQ(s.get_status_code(), 302);
        EXPECT_EQ(s.get_response_header("Location"), "/evil.com/p") << "input=" << evil;
    }

    /* 5. ReDoS pattern hitting PCRE2 match_limit fails closed with HTTP 500 (never fail-open) */
    free(dir.data.redirect.pattern);
    free(dir.value);
    dir.data.redirect.status_code = 403;
    dir.data.redirect.pattern = strdup("^(a+)+$");
    dir.value = nullptr;
    {
        MockSession s;
        std::string redos_uri = "/" + std::string(40, 'a') + "!";
        /* Pattern lacks leading '/', anchor against a+ inside path */
        free(dir.data.redirect.pattern);
        dir.data.redirect.pattern = strdup("^/(a+)+$");
        s.set_request_uri(redos_uri);
        EXPECT_EQ(exec_redirect_match(s.handle(), &dir), 1);
        EXPECT_EQ(s.get_status_code(), 500);
    }

    free(dir.data.redirect.pattern);
    free(dir.value);
}

TEST(V214ApacheCompat, IfNestedFilesMatchAndAddDefaultCharsetScopeAndOverride)
{
    mock_lsiapi::reset_global_state();
    htaccess_cache_init(64);
    MNAME.init_pf(&MNAME);

    lsi_callback_pf req_cb = nullptr;
    lsi_callback_pf resp_cb = nullptr;
    for (int i = 0; MNAME.serverhook && MNAME.serverhook[i].cb != nullptr; i++) {
        if (MNAME.serverhook[i].index == LSI_HKPT_URI_MAP)
            req_cb = MNAME.serverhook[i].cb;
        else if (MNAME.serverhook[i].index == LSI_HKPT_SEND_RESP_HEADER)
            resp_cb = MNAME.serverhook[i].cb;
    }
    ASSERT_NE(req_cb, nullptr);
    ASSERT_NE(resp_cb, nullptr);

    ScopedTmpTree tree;
    tree.mkdir_rel("sub");
    tree.write_file(".htaccess", "AddDefaultCharset UTF-8\n"
                                 "<If \"%{HTTP:X-Mode} == 'on'\">\n"
                                 "  <FilesMatch \"\\.txt$\">\n"
                                 "    Header set X-Nested-FM \"hit\"\n"
                                 "  </FilesMatch>\n"
                                 "</If>\n");
    tree.write_file("sub/.htaccess", "AddDefaultCharset Off\n");
    tree.write_file("a.txt", "hello\n");
    tree.write_file("style.css", "body{}\n");
    tree.write_file("sub/b.txt", "world\n");

    auto run_req_resp = [&](MockSession &s, const char *uri, const char *ct, const char *hdr_mode) {
        s.set_doc_root(tree.root());
        s.set_request_uri(uri);
        s.set_method("GET");
        s.set_status_code(200);
        if (hdr_mode)
            s.add_request_header("X-Mode", hdr_mode);
        lsi_param_t p = {};
        p.session = s.handle();
        EXPECT_EQ(req_cb(&p), LSI_OK);
        s.add_response_header("Content-Type", ct);
        EXPECT_EQ(resp_cb(&p), LSI_OK);
    };

    /* 1. <If> + nested <FilesMatch> applies Header AND text/plain gets UTF-8 */
    {
        MockSession s;
        run_req_resp(s, "/a.txt", "text/plain", "on");
        EXPECT_EQ(s.get_response_header("X-Nested-FM"), "hit");
        EXPECT_EQ(s.get_response_header("Content-Type"), "text/plain; charset=UTF-8");
    }

    /* 2. text/css MUST NOT receive AddDefaultCharset; non-matching .css skips nested FilesMatch */
    {
        MockSession s;
        run_req_resp(s, "/style.css", "text/css", "on");
        EXPECT_FALSE(s.has_response_header("X-Nested-FM"));
        EXPECT_EQ(s.get_response_header("Content-Type"), "text/css");
    }

    /* 3. Child subdirectory AddDefaultCharset Off overrides parent UTF-8 */
    {
        MockSession s;
        run_req_resp(s, "/sub/b.txt", "text/plain", "off");
        EXPECT_FALSE(s.has_response_header("X-Nested-FM"));
        EXPECT_EQ(s.get_response_header("Content-Type"), "text/plain");
    }

    /* 4. <If> / <FilesMatch> AddDefaultCharset Off and charset override beat outer UTF-8 */
    tree.mkdir_rel("cond_adc");
    tree.write_file("cond_adc/.htaccess", "AddDefaultCharset UTF-8\n"
                                          "<FilesMatch \"\\.nochar$\">\n"
                                          "  AddDefaultCharset Off\n"
                                          "</FilesMatch>\n"
                                          "<If \"%{HTTP:X-Mode} == 'off'\">\n"
                                          "  AddDefaultCharset Off\n"
                                          "</If>\n"
                                          "<ElseIf \"%{HTTP:X-Mode} == 'latin'\">\n"
                                          "  AddDefaultCharset ISO-8859-1\n"
                                          "</ElseIf>\n");
    tree.write_file("cond_adc/p.txt", "x\n");
    tree.write_file("cond_adc/q.nochar", "x\n");
    {
        MockSession s;
        run_req_resp(s, "/cond_adc/p.txt", "text/plain", "off");
        EXPECT_EQ(s.get_response_header("Content-Type"), "text/plain");
    }
    {
        MockSession s;
        run_req_resp(s, "/cond_adc/p.txt", "text/plain", "latin");
        EXPECT_EQ(s.get_response_header("Content-Type"), "text/plain; charset=ISO-8859-1");
    }
    {
        MockSession s;
        run_req_resp(s, "/cond_adc/q.nochar", "text/plain", "none");
        EXPECT_EQ(s.get_response_header("Content-Type"), "text/plain");
    }

    /* 5. Nested invalid <FilesMatch> inside <If> / <Files> fails closed with HTTP 500 */
    tree.mkdir_rel("bad_fm");
    tree.write_file("bad_fm/.htaccess", "<If \"%{HTTP:X-Mode} == 'bad'\">\n"
                                        "  <FilesMatch \"[unclosed\">\n"
                                        "    Header set X-Should-Fail \"1\"\n"
                                        "  </FilesMatch>\n"
                                        "</If>\n"
                                        "<Files \"err.txt\">\n"
                                        "  <FilesMatch \"[unclosed2\">\n"
                                        "    Header set X-Should-Fail2 \"1\"\n"
                                        "  </FilesMatch>\n"
                                        "</Files>\n");
    tree.write_file("bad_fm/ok.txt", "ok\n");
    tree.write_file("bad_fm/err.txt", "err\n");
    {
        MockSession s;
        run_req_resp(s, "/bad_fm/ok.txt", "text/plain", "bad");
        EXPECT_EQ(s.get_status_code(), 500);
        EXPECT_FALSE(s.has_response_header("X-Should-Fail"));
    }
    {
        MockSession s;
        run_req_resp(s, "/bad_fm/err.txt", "text/plain", "none");
        EXPECT_EQ(s.get_status_code(), 500);
        EXPECT_FALSE(s.has_response_header("X-Should-Fail2"));
    }

    mod_htaccess_cleanup(&MNAME);
}

TEST(V214ConformanceFixes, RegexAndFilesMatchCacheNoThrashing)
{
    /* Verify htre_get_cached holds 64 distinct patterns without thrashing,
     * handles >64 eviction cleanly, and clamps oversized nmatch safely. */
    htre_thread_cleanup();
    std::vector<htre_regex_t *> first_ptrs;
    for (int i = 0; i < 64; i++) {
        std::string pat = "^pattern_" + std::to_string(i) + "_[0-9]+$";
        htre_regex_t *re = htre_get_cached(1, pat.c_str(), 0, nullptr, 0);
        ASSERT_NE(re, nullptr);
        first_ptrs.push_back(re);
    }
    for (int i = 0; i < 64; i++) {
        std::string pat = "^pattern_" + std::to_string(i) + "_[0-9]+$";
        htre_regex_t *re = htre_get_cached(1, pat.c_str(), 0, nullptr, 0);
        EXPECT_EQ(re, first_ptrs[i]) << "htre cache thrashed at pattern " << i;
    }
    /* Trigger LRU eviction beyond 64 slots + oversized nmatch clamp */
    for (int i = 64; i < 80; i++) {
        std::string pat = "^pattern_" + std::to_string(i) + "_([0-9]+)$";
        htre_regex_t *re = htre_get_cached(1, pat.c_str(), 0, nullptr, 0);
        ASSERT_NE(re, nullptr);
        htre_match_t m[HTRE_MAX_GROUPS];
        std::string subj = "pattern_" + std::to_string(i) + "_42";
        EXPECT_EQ(htre_exec(re, subj.c_str(), 100, m), HTRE_MATCH);
    }
    htre_thread_cleanup();

    /* Verify >64 <FilesMatch> patterns exercise full FIFO eviction + invalid pattern
     * failure after eviction without dangling pointers or leaks under ASan/LSan. */
    for (int i = 0; i < 80; i++) {
        std::string pat = "\\.evict" + std::to_string(i) + "$";
        std::string fn = "file.evict" + std::to_string(i);
        EXPECT_EQ(fm_regex_matches(pat.c_str(), fn.c_str()), 1);
    }
    EXPECT_EQ(fm_regex_matches("[invalid_after_evict", "file.txt"), -1);
    EXPECT_EQ(fm_regex_matches("\\.evict79$", "file.evict79"), 1);
    fm_regex_cache_cleanup();

    mock_lsiapi::reset_global_state();
    htaccess_cache_init(64);
    MNAME.init_pf(&MNAME);

    ScopedTmpTree tree;
    std::string ht;
    for (int i = 0; i < 12; i++) {
        ht += "<FilesMatch \"\\.ext" + std::to_string(i) + "$\">\n";
        ht += "  Header set X-FM-Hit \"m" + std::to_string(i) + "\"\n";
        ht += "</FilesMatch>\n";
    }
    tree.write_file(".htaccess", ht);
    tree.write_file("sample.ext11", "ok");

    lsi_callback_pf req_cb = nullptr;
    lsi_callback_pf resp_cb = nullptr;
    for (int i = 0; MNAME.serverhook && MNAME.serverhook[i].cb != nullptr; i++) {
        if (MNAME.serverhook[i].index == LSI_HKPT_URI_MAP)
            req_cb = MNAME.serverhook[i].cb;
        else if (MNAME.serverhook[i].index == LSI_HKPT_SEND_RESP_HEADER)
            resp_cb = MNAME.serverhook[i].cb;
    }
    ASSERT_NE(req_cb, nullptr);
    ASSERT_NE(resp_cb, nullptr);

    MockSession s;
    s.set_doc_root(tree.root());
    s.set_request_uri("/sample.ext11");
    s.set_method("GET");
    s.set_status_code(200);
    lsi_param_t p = {};
    p.session = s.handle();
    ASSERT_EQ(req_cb(&p), LSI_OK);
    ASSERT_EQ(resp_cb(&p), LSI_OK);
    EXPECT_EQ(s.get_response_header("X-FM-Hit"), "m11");

    mod_htaccess_cleanup(&MNAME);
}
