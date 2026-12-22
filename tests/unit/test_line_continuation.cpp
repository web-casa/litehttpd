/**
 * test_line_continuation.cpp - Apache trailing-backslash line continuation
 */
#include <gtest/gtest.h>
#include <cstdlib>
#include <cstring>
#include <string>

#include "mock_lsiapi.h"

extern "C" {
#include "htaccess_directive.h"
#include "htaccess_parser.h"
}

static htaccess_directive_t *parse(const std::string &s)
{
    return htaccess_parse(s.c_str(), s.size(), "t");
}

TEST(LineContinuation, DenyListSpansLines)
{
    for (const char *nl : {"\n", "\r\n"}) {
        std::string s = std::string("Deny from 192.0.2.1 \\") + nl + "  192.0.2.2 \\" + nl +
                        "  192.0.2.3" + nl + "Order Allow,Deny" + nl;
        auto *d = parse(s);
        ASSERT_NE(d, nullptr);
        const htaccess_directive_t *c = d;
        for (const char *ip : {"192.0.2.1", "192.0.2.2", "192.0.2.3"}) {
            ASSERT_NE(c, nullptr);
            EXPECT_EQ(c->type, DIR_DENY_FROM);
            EXPECT_STREQ(c->value, ip);
            EXPECT_EQ(c->line_number, 1);
            c = c->next;
        }
        ASSERT_NE(c, nullptr);
        EXPECT_EQ(c->type, DIR_ORDER);
        EXPECT_EQ(c->line_number, 4); /* physical numbering is preserved */
        EXPECT_EQ(c->next, nullptr);
        htaccess_directives_free(d);
    }
}

TEST(LineContinuation, QuotedHeaderValue)
{
    auto *d = parse("Header set Content-Security-Policy \"default-src 'self'; \\\n"
                    "script-src 'self'\"\n");
    ASSERT_NE(d, nullptr);
    EXPECT_STREQ(d->value, "default-src 'self'; script-src 'self'");
    EXPECT_EQ(d->next, nullptr);
    htaccess_directives_free(d);
}

TEST(LineContinuation, OnlyImmediatelyBeforeNewline)
{
    /* Backslash followed by blanks, or at EOF, is not a continuation. */
    auto *d = parse("SetEnv A x\\ \nSetEnv B y\\");
    ASSERT_NE(d, nullptr);
    EXPECT_STREQ(d->value, "x\\");
    ASSERT_NE(d->next, nullptr);
    EXPECT_STREQ(d->next->value, "y\\");
    htaccess_directives_free(d);
}

TEST(LineContinuation, EmbeddedNulStillRejectsWholeLogicalLine)
{
    const char raw[] = "SetEnv A x \\\n\0junk\nSetEnv B y\n";
    auto *d = htaccess_parse(raw, sizeof(raw) - 1, "t");
    ASSERT_NE(d, nullptr);
    EXPECT_STREQ(d->name, "B");
    EXPECT_EQ(d->next, nullptr);
    htaccess_directives_free(d);
}

TEST(LineContinuation, TrailingBackslashBeforeFinalNewlineIsFolded)
{
    auto *d = parse("SetEnv A foo\\\n");
    ASSERT_NE(d, nullptr);
    EXPECT_STREQ(d->name, "A");
    EXPECT_STREQ(d->value, "foo");
    EXPECT_EQ(d->next, nullptr);
    htaccess_directives_free(d);
}

TEST(LineContinuation, CommentLineContinuationFoldsNextLineIntoComment)
{
    auto *d = parse("# comment \\\nSetEnv SKIPPED 1\nSetEnv KEPT 2\n");
    ASSERT_NE(d, nullptr);
    EXPECT_STREQ(d->name, "KEPT");
    EXPECT_STREQ(d->value, "2");
    EXPECT_EQ(d->line_number, 3);
    EXPECT_EQ(d->next, nullptr);
    htaccess_directives_free(d);
}
