/**
 * test_exec_dirindex.cpp - Unit tests for DirectoryIndex executor
 */
#include <gtest/gtest.h>
#include <cstring>
#include "mock_lsiapi.h"

extern "C" {
#include "htaccess_exec_dirindex.h"
#include "htaccess_directive.h"
}

class DirIndexTest : public ::testing::Test {
  protected:
    void SetUp() override
    {
        mock_lsiapi::reset_global_state();
        session_.reset();
    }
    MockSession session_;
};

TEST_F(DirIndexTest, SingleFileExists)
{
    session_.set_request_uri("/app/");
    session_.add_existing_file("/var/www/html/app/index.html");
    auto *d = (htaccess_directive_t *)calloc(1, sizeof(htaccess_directive_t));
    d->type = DIR_DIRECTORY_INDEX;
    d->value = strdup("index.html");

    int rc = exec_directory_index(session_.handle(), d, "/var/www/html/app");
    EXPECT_EQ(rc, 1);
    EXPECT_EQ(session_.get_internal_uri(), "/app/index.html");
    htaccess_directives_free(d);
}

TEST_F(DirIndexTest, FirstExistingFileSelected)
{
    /* index.html doesn't exist, index.php does */
    session_.set_request_uri("/");
    session_.add_existing_file("/var/www/html/index.php");
    auto *d = (htaccess_directive_t *)calloc(1, sizeof(htaccess_directive_t));
    d->type = DIR_DIRECTORY_INDEX;
    d->value = strdup("index.html index.php default.htm");

    int rc = exec_directory_index(session_.handle(), d, "/var/www/html");
    EXPECT_EQ(rc, 1);
    EXPECT_EQ(session_.get_internal_uri(), "/index.php");
    htaccess_directives_free(d);
}

TEST_F(DirIndexTest, NoFileExistsFallback)
{
    session_.set_request_uri("/");
    auto *d = (htaccess_directive_t *)calloc(1, sizeof(htaccess_directive_t));
    d->type = DIR_DIRECTORY_INDEX;
    d->value = strdup("index.html index.php");

    int rc = exec_directory_index(session_.handle(), d, "/var/www/html");
    EXPECT_EQ(rc, 0);
    EXPECT_TRUE(session_.get_internal_uri().empty());
    htaccess_directives_free(d);
}

TEST_F(DirIndexTest, TrailingSlashInDir)
{
    session_.set_request_uri("/subdir/");
    session_.add_existing_file("/var/www/html/subdir/index.html");
    auto *d = (htaccess_directive_t *)calloc(1, sizeof(htaccess_directive_t));
    d->type = DIR_DIRECTORY_INDEX;
    d->value = strdup("index.html");

    int rc = exec_directory_index(session_.handle(), d, "/var/www/html/subdir/");
    EXPECT_EQ(rc, 1);
    EXPECT_EQ(session_.get_internal_uri(), "/subdir/index.html");
    htaccess_directives_free(d);
}

TEST_F(DirIndexTest, QueryStringSplitOnRelativeAndRootRelativeTargets)
{
    /* Relative DirectoryIndex index.php?lang=en splits URI and query string */
    session_.set_doc_root("/var/www/html");
    session_.set_request_uri("/app/");
    session_.set_query_string("old=1");
    session_.add_existing_file("/var/www/html/app/index.php");
    auto *d1 = (htaccess_directive_t *)calloc(1, sizeof(htaccess_directive_t));
    d1->type = DIR_DIRECTORY_INDEX;
    d1->value = strdup("index.php?lang=en");

    EXPECT_EQ(exec_directory_index(session_.handle(), d1, "/var/www/html/app"), 1);
    EXPECT_EQ(session_.get_request_uri(), "/app/index.php");
    EXPECT_EQ(session_.get_query_string(), "lang=en");
    EXPECT_EQ(session_.get_internal_uri(), "/app/index.php?lang=en");
    htaccess_directives_free(d1);

    /* Root-relative DirectoryIndex /sub/router.php?route=home splits URI and query string */
    session_.reset();
    session_.set_doc_root("/var/www/html");
    session_.set_request_uri("/app/");
    session_.set_query_string("old=1");
    session_.add_existing_file("/var/www/html/sub/router.php");
    auto *d2 = (htaccess_directive_t *)calloc(1, sizeof(htaccess_directive_t));
    d2->type = DIR_DIRECTORY_INDEX;
    d2->value = strdup("/sub/router.php?route=home");

    EXPECT_EQ(exec_directory_index(session_.handle(), d2, "/var/www/html/app"), 1);
    EXPECT_EQ(session_.get_request_uri(), "/sub/router.php");
    EXPECT_EQ(session_.get_query_string(), "route=home");
    EXPECT_EQ(session_.get_internal_uri(), "/sub/router.php?route=home");
    htaccess_directives_free(d2);

    /* Trailing '?' clears existing query string, while plain filename preserves it */
    session_.reset();
    session_.set_doc_root("/var/www/html");
    session_.set_request_uri("/app/");
    session_.set_query_string("keep=1");
    session_.add_existing_file("/var/www/html/app/index.php");
    auto *d3 = (htaccess_directive_t *)calloc(1, sizeof(htaccess_directive_t));
    d3->type = DIR_DIRECTORY_INDEX;
    d3->value = strdup("index.php");
    EXPECT_EQ(exec_directory_index(session_.handle(), d3, "/var/www/html/app"), 1);
    EXPECT_EQ(session_.get_request_uri(), "/app/index.php");
    EXPECT_EQ(session_.get_query_string(), "keep=1");
    htaccess_directives_free(d3);

    session_.reset();
    session_.set_doc_root("/var/www/html");
    session_.set_request_uri("/app/");
    session_.set_query_string("drop=1");
    session_.add_existing_file("/var/www/html/app/index.php");
    auto *d4 = (htaccess_directive_t *)calloc(1, sizeof(htaccess_directive_t));
    d4->type = DIR_DIRECTORY_INDEX;
    d4->value = strdup("index.php?");
    EXPECT_EQ(exec_directory_index(session_.handle(), d4, "/var/www/html/app"), 1);
    EXPECT_EQ(session_.get_request_uri(), "/app/index.php");
    EXPECT_EQ(session_.get_query_string(), "");
    htaccess_directives_free(d4);
}
