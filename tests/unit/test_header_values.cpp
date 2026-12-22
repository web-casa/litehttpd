/**
 * test_header_values.cpp - multi-value Header edit, quoting and conditions
 */
#include <gtest/gtest.h>
#include <cstdlib>
#include <cstring>
#include <string>

#include "mock_lsiapi.h"

#include <vector>

extern "C" {
#include "htaccess_directive.h"
#include "htaccess_exec_header.h"
#include "htaccess_parser.h"
#include "htaccess_printer.h"
}

using V = std::vector<std::string>;

class HeaderValuesTest : public ::testing::Test {
  protected:
    void SetUp() override
    {
        mock_lsiapi::reset_global_state();
        session_.reset();
    }
    void run(const std::string &conf)
    {
        auto *d = htaccess_parse(conf.c_str(), conf.size(), "t");
        ASSERT_NE(d, nullptr) << conf;
        for (auto *c = d; c; c = c->next) {
            if (htaccess_is_header_directive(c->type))
                exec_header(session_.handle(), c);
            else
                exec_request_header(session_.handle(), c);
        }
        htaccess_directives_free(d);
    }
    MockSession session_;
};

TEST_F(HeaderValuesTest, EditKeepsSetCookieLinesSeparate)
{
    session_.add_response_header("Set-Cookie", "a=1; Expires=Wed, 21 Oct 2026 07:28:00 GMT");
    session_.add_response_header("Set-Cookie", "b=2");
    run("Header always edit Set-Cookie ^(.*)$ \"$1; HttpOnly; Secure\"\n");
    EXPECT_EQ(session_.get_all_response_headers("Set-Cookie"),
              (V{"a=1; Expires=Wed, 21 Oct 2026 07:28:00 GMT; HttpOnly; Secure",
                 "b=2; HttpOnly; Secure"}));
    /* A second edit in the same pass must see the edited lines. */
    run("Header always edit Set-Cookie Secure$ \"Secure; SameSite=Lax\"\n");
    EXPECT_EQ(session_.get_all_response_headers("Set-Cookie"),
              (V{"a=1; Expires=Wed, 21 Oct 2026 07:28:00 GMT; HttpOnly; Secure; SameSite=Lax",
                 "b=2; HttpOnly; Secure; SameSite=Lax"}));
}

TEST_F(HeaderValuesTest, EditWithoutMatchLeavesLinesUntouched)
{
    session_.add_response_header("Set-Cookie", "a=1");
    session_.add_response_header("Set-Cookie", "b=2");
    run("Header edit Set-Cookie nomatch x\n");
    EXPECT_EQ(session_.get_all_response_headers("Set-Cookie"), (V{"a=1", "b=2"}));
}

TEST_F(HeaderValuesTest, EscapedQuotesAreUnescaped)
{
    run("Header set Link \"</a.css>; rel=\\\"preload\\\"; as=style\"\n");
    EXPECT_EQ(session_.get_response_header("Link"), "</a.css>; rel=\"preload\"; as=style");
    run("Header set X-Tag \"\\\"abc\\\"\"\n");
    EXPECT_EQ(session_.get_response_header("X-Tag"), "\"abc\"");
}

TEST_F(HeaderValuesTest, QuotedValueWithEnvLikeTextIsNotACondition)
{
    run("Header set X-A \"say \\\"hi\\\" env=X\"\n");
    EXPECT_EQ(session_.get_response_header("X-A"), "say \"hi\" env=X");
}

TEST_F(HeaderValuesTest, UnsupportedExprConditionIsRejectedNotEmitted)
{
    for (const char *line : {"Header set X-A \"v\" \"expr=%{REQUEST_STATUS} == 200\"\n",
                             "Header set X-A v expr=true\n", "Header set X-A foo bar expr=true\n",
                             "Header set X-A foo bar \"expr=%{REQUEST_STATUS} == 200\"\n",
                             "Header unset X-A expr=true\n", "Header edit X-A a b expr=true\n",
                             "RequestHeader set X-A \"v\" \"expr=%{REQUEST_METHOD} == 'GET'\"\n",
                             "RequestHeader unset X-A expr=true\n"}) {
        auto *d = htaccess_parse(line, strlen(line), "t");
        EXPECT_EQ(d, nullptr) << line;
        htaccess_directives_free(d);
    }
}

TEST_F(HeaderValuesTest, CaseInsensitiveAndTabEnvConditions)
{
    run("Header set X-A foo\tENV=FLAG\n");
    EXPECT_FALSE(session_.has_response_header("X-A"));
    session_.add_env_var("FLAG", "1");
    run("Header set X-A foo\tENV=FLAG\n");
    EXPECT_EQ(session_.get_response_header("X-A"), "foo");
}

TEST_F(HeaderValuesTest, RequestHeaderHonoursEnvCondition)
{
    run("RequestHeader set X-Forwarded-Proto \"https\" env=IS_TLS\n");
    EXPECT_FALSE(session_.has_request_header("X-Forwarded-Proto"));
    session_.add_env_var("IS_TLS", "1");
    run("RequestHeader set X-Forwarded-Proto https env=IS_TLS\n");
    EXPECT_EQ(session_.get_request_header("X-Forwarded-Proto"), "https");
    run("RequestHeader unset X-Forwarded-Proto env=!IS_TLS\n");
    EXPECT_TRUE(session_.has_request_header("X-Forwarded-Proto"));
}

TEST_F(HeaderValuesTest, RequestHeaderExpandsEnvFormat)
{
    session_.add_env_var("WHO", "alice");
    run("RequestHeader set X-Who \"u=%{WHO}e\"\n");
    EXPECT_EQ(session_.get_request_header("X-Who"), "u=alice");
}

TEST_F(HeaderValuesTest, PrinterRoundTripsQuotesAndConditions)
{
    for (const char *line :
         {"Header set X-A \"\\\"abc\\\"\"\n", "Header always set X-A \"a \\\"b\\\" env=c\" env=Z\n",
          "Header set X-A \"a ENV=1\"\n", "Header set X-A \"a\tenv=1\"\n",
          "RequestHeader set X-A \"a \\\"b\\\"\" env=Z\n", "RequestHeader unset X-A env=!Z\n"}) {
        auto *d = htaccess_parse(line, strlen(line), "t");
        ASSERT_NE(d, nullptr) << line;
        char *out = htaccess_print(d);
        ASSERT_NE(out, nullptr);
        auto *d2 = htaccess_parse(out, strlen(out), "t");
        ASSERT_NE(d2, nullptr) << out;
        EXPECT_STREQ(d->value, d2->value) << out;
        EXPECT_STREQ(d->env_condition, d2->env_condition) << out;
        free(out);
        htaccess_directives_free(d);
        htaccess_directives_free(d2);
    }
}
