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

} // namespace
