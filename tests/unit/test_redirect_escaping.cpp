/**
 * test_redirect_escaping.cpp - Location escaping of decoded request paths
 *
 * OLS hands modules the percent-DECODED path, so request-derived text must be
 * re-encoded before it is written to Location.
 */
#include <gtest/gtest.h>
#include <cstdlib>
#include <cstring>
#include <string>

#include "mock_lsiapi.h"

extern "C" {
#include "htaccess_directive.h"
#include "htaccess_exec_redirect.h"
#include "htaccess_parser.h"
}

class RedirectEscapingTest : public ::testing::Test {
  protected:
    void SetUp() override
    {
        mock_lsiapi::reset_global_state();
        session_.reset();
    }
    std::string location(const std::string &conf, const std::string &uri, const char *qs = nullptr)
    {
        session_.reset();
        session_.set_request_uri(uri);
        if (qs)
            session_.set_query_string(qs);
        auto *d = htaccess_parse(conf.c_str(), conf.size(), "t");
        if (!d)
            return "<parse>";
        if (d->type == DIR_REDIRECT)
            exec_redirect(session_.handle(), d);
        else
            exec_redirect_match(session_.handle(), d);
        htaccess_directives_free(d);
        return session_.get_response_header("Location");
    }
    MockSession session_;
};

TEST_F(RedirectEscapingTest, RedirectTailIsReencoded)
{
    const char *conf = "Redirect 301 /old https://example.com/new\n";
    EXPECT_EQ(location(conf, "/old/a b"), "https://example.com/new/a%20b");
    EXPECT_EQ(location(conf, "/old/\xE4\xBD\xA0"), "https://example.com/new/%E4%BD%A0");
    EXPECT_EQ(location(conf, "/old/100%"), "https://example.com/new/100%25");
    EXPECT_EQ(location(conf, "/old/a-b_c.~!$&'()*+,;=:@/d"),
              "https://example.com/new/a-b_c.~!$&'()*+,;=:@/d");
}

TEST_F(RedirectEscapingTest, DecodedDelimitersCannotInjectQueryOrFragment)
{
    const char *conf = "Redirect 301 /old https://example.com/new\n";
    EXPECT_EQ(location(conf, "/old/a?x=1", "y=2"), "https://example.com/new/a%3Fx=1?y=2");
    EXPECT_EQ(location(conf, "/old/a#f", "y=2"), "https://example.com/new/a%23f?y=2");
}

TEST_F(RedirectEscapingTest, RedirectMatchCapturesAreReencoded)
{
    EXPECT_EQ(location("RedirectMatch 301 ^/old/(.*)$ https://example.com/$1\n", "/old/a b?c"),
              "https://example.com/a%20b%3Fc");
}

TEST_F(RedirectEscapingTest, QuestionMarkInsideFragmentIsNotAQuery)
{
    const char *conf = "Redirect 301 /old https://example.com/app#/view?tab=1\n";
    EXPECT_EQ(location(conf, "/old/x", "y=2"), "https://example.com/app/x?y=2#/view?tab=1");
}
