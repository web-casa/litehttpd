/**
 * test_merge_same_file.cpp - siblings of one .htaccess never shadow each other
 */
#include <gtest/gtest.h>
#include <cstdlib>
#include <cstring>
#include <string>

#include "mock_lsiapi.h"

#include <filesystem>
#include <fstream>
#include <vector>

extern "C" {
#include "htaccess_cache.h"
#include "htaccess_directive.h"
#include "htaccess_dirwalker.h"
}

class MergeSameFileTest : public ::testing::Test {
  protected:
    void SetUp() override
    {
        ASSERT_EQ(htaccess_cache_init(16), 0);
        char templ[] = "/tmp/litehttpd-merge-XXXXXX";
        ASSERT_NE(mkdtemp(templ), nullptr);
        root_ = templ;
        std::filesystem::create_directory(root_ + "/sub");
    }
    void TearDown() override
    {
        htaccess_cache_destroy();
        std::filesystem::remove_all(root_);
    }
    void write(const std::string &rel, const std::string &s)
    {
        const std::string path = root_ + rel;
        std::ofstream(path) << s;
        std::filesystem::permissions(path, std::filesystem::perms(0644));
    }
    std::vector<std::string> values(directive_type_t t)
    {
        std::vector<std::string> out;
        auto *m = htaccess_dirwalk(nullptr, root_.c_str(), (root_ + "/sub").c_str());
        for (auto *d = m; d; d = d->next)
            if (d->type == t)
                out.push_back(d->value ? d->value : "");
        htaccess_directives_free(m);
        return out;
    }
    std::string root_;
};

using V = std::vector<std::string>;

TEST_F(MergeSameFileTest, RepeatedHeaderAddSurvivesUnrelatedParent)
{
    write("/.htaccess", "Header set X-Parent p\n");
    write("/sub/.htaccess", "Header add Link a\nHeader add Link b\n");
    EXPECT_EQ(values(DIR_HEADER_ADD), (V{"a", "b"}));
}

TEST_F(MergeSameFileTest, ConditionalHeaderSetVariantsSurvive)
{
    write("/.htaccess", "Header set X-Env parent\n");
    write("/sub/.htaccess", "Header set X-Env a env=A\nHeader set X-Env b env=B\n");
    /* The parent value is still shadowed, both child variants remain. */
    EXPECT_EQ(values(DIR_HEADER_SET), (V{"a", "b"}));
}

TEST_F(MergeSameFileTest, FirstRedirectInFileStillWins)
{
    write("/.htaccess", "Header set X-Parent p\n");
    write("/sub/.htaccess", "Redirect 301 /sub/a /first\nRedirect 301 /sub/a /second\n");
    EXPECT_EQ(values(DIR_REDIRECT), (V{"/first", "/second"}));
}

TEST_F(MergeSameFileTest, ChildStillOverridesParent)
{
    write("/.htaccess", "Header set X-A parent\nErrorDocument 404 /p.html\n");
    write("/sub/.htaccess", "Header set X-A child\nErrorDocument 404 /c.html\n");
    EXPECT_EQ(values(DIR_HEADER_SET), (V{"child"}));
    EXPECT_EQ(values(DIR_ERROR_DOCUMENT), (V{"/c.html"}));
}
