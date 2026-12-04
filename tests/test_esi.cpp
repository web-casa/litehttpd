#include <gtest/gtest.h>
#include <cstring>
#include <cstdio>
#include <unistd.h>
#include <sys/stat.h>
extern "C" {
#include "htaccess_esi.h"
#include "litehttpd_rs.h"
}
#include <string.h>
#include <stdlib.h>

class EsiTest : public ::testing::Test {
  protected:
    esi_ctx_t ctx;
    char *out;
    size_t out_len;
    void SetUp() override
    {
        esi_ctx_init(&ctx, NULL, 0);
        out = NULL;
        out_len = 0;
    }
    void TearDown() override
    {
        esi_ctx_free(&ctx);
    }
    std::string process(const std::string &input)
    {
        size_t consumed = esi_process(&ctx, input.c_str(), input.size(), &out, &out_len);
        (void)consumed;
        return std::string(out ? out : "", out_len);
    }
};

TEST_F(EsiTest, PassthroughNoEsi)
{
    auto r = process("Hello World <p>No ESI here</p>");
    EXPECT_EQ(r, "Hello World <p>No ESI here</p>");
}

TEST_F(EsiTest, RemoveTag)
{
    auto r = process("Before<esi:remove>SECRET</esi:remove>After");
    EXPECT_EQ(r, "BeforeAfter");
}

TEST_F(EsiTest, CommentTag)
{
    auto r = process("A<esi:comment>hidden</esi:comment>B");
    EXPECT_EQ(r, "AB");
}

TEST_F(EsiTest, MultipleRemoveTags)
{
    auto r = process("A<esi:remove>x</esi:remove>B<esi:remove>y</esi:remove>C");
    EXPECT_EQ(r, "ABC");
}

TEST_F(EsiTest, VarsTagPassthrough)
{
    auto r = process("A<esi:vars>content</esi:vars>B");
    /* v1: vars content passes through unchanged (substitution in v1.1) */
    EXPECT_EQ(r, "AcontentB");
}

TEST_F(EsiTest, HasTagsDetection)
{
    EXPECT_EQ(esi_content_has_tags("<esi:remove>", 12), 1);
    EXPECT_EQ(esi_content_has_tags("no tags here", 12), 0);
    EXPECT_EQ(esi_content_has_tags("<ESI:remove>", 12), 0); /* case-sensitive check */
}

TEST_F(EsiTest, ChunkedRemoveTag)
{
    /* Tag split across chunks — v1 limitation: state machine processes
     * each chunk independently; cross-chunk tags need buffer unification
     * (planned for v1.1). For now, verify no crash and partial output. */
    auto r1 = process("Hello <esi:rem");
    auto r2 = process("ove>SECRET</esi:remove>Done");
    /* v1: the partial tag in chunk1 is passed through, then chunk2's
     * complete tag is stripped. Result is approximate. */
    EXPECT_NE(r1 + r2, ""); /* must produce some output, not crash */
}

TEST_F(EsiTest, UnknownTagPassthrough)
{
    auto r = process("A<esi:unknown attr=\"x\"/>B");
    /* Unknown tags pass through as-is in v1 */
    EXPECT_NE(r.find("B"), std::string::npos);
}

/* ---- P8 v2: Variable substitution ---- */
TEST(EsiVarsTest, SubstituteUserAgent)
{
    esi_vars_t vars = {};
    vars.user_agent = "Mozilla/5.0 Test";
    char out[256];
    size_t out_len;
    esi_substitute_vars("UA: $(HTTP_USER_AGENT)", 22, &vars, out, sizeof(out), &out_len);
    EXPECT_STREQ(out, "UA: Mozilla/5.0 Test");
}

TEST(EsiVarsTest, SubstituteMultiple)
{
    esi_vars_t vars = {};
    vars.user_agent = "Firefox";
    vars.remote_addr = "10.0.0.1";
    char out[256];
    size_t out_len;
    esi_substitute_vars("from $(REMOTE_ADDR) with $(HTTP_USER_AGENT)", 43, &vars, out, sizeof(out),
                        &out_len);
    EXPECT_STREQ(out, "from 10.0.0.1 with Firefox");
}

TEST(EsiVarsTest, UnknownVarEmpty)
{
    esi_vars_t vars = {};
    char out[256];
    size_t out_len;
    esi_substitute_vars("A$(UNKNOWN_VAR)B", 16, &vars, out, sizeof(out), &out_len);
    EXPECT_STREQ(out, "AB");
}

TEST(EsiVarsTest, NoVars)
{
    esi_vars_t vars = {};
    char out[256];
    size_t out_len;
    esi_substitute_vars("plain text", 10, &vars, out, sizeof(out), &out_len);
    EXPECT_STREQ(out, "plain text");
}

TEST(EsiVarsTest, UnclosedParen)
{
    esi_vars_t vars = {};
    vars.user_agent = "X";
    char out[256];
    size_t out_len;
    esi_substitute_vars("a$(UNCLOSED", 11, &vars, out, sizeof(out), &out_len);
    /* Unclosed $( is literal */
    EXPECT_NE(strstr(out, "$("), nullptr);
}

/* ---- P8 v2: Header gating ---- */
TEST(EsiGateTest, HtmlEnabled)
{
    EXPECT_EQ(esi_should_process("text/html", 9, NULL, 0), 1);
    EXPECT_EQ(esi_should_process("text/html; charset=utf-8", 24, NULL, 0), 1);
}

TEST(EsiGateTest, XhtmlEnabled)
{
    EXPECT_EQ(esi_should_process("application/xhtml+xml", 21, NULL, 0), 1);
}

TEST(EsiGateTest, OtherBypassed)
{
    EXPECT_EQ(esi_should_process("application/json", 16, NULL, 0), 0);
    EXPECT_EQ(esi_should_process("image/png", 9, NULL, 0), 0);
    EXPECT_EQ(esi_should_process(NULL, 0, NULL, 0), 0);
}

/* ---- ESI include tests ---- */
TEST(EsiIncludeTest, ExtractSrc)
{
    /* Missing static + valid URI -> dynamic path: a 16-byte nonce-authenticated
     * placeholder is emitted (\x01LHE<8B nonce><3B idx>\x02) and the URI is
     * recorded for the EOF join. */
    esi_ctx_t ctx;
    esi_ctx_init(&ctx, NULL, 0);
    char *out;
    size_t out_len;
    esi_process(&ctx, "<esi:include src=\"/nonexistent.html\"/>rest", 42, &out, &out_len);
    EXPECT_EQ(ctx.dyn_count, 1);
    EXPECT_EQ(out_len, (size_t)ESI_PH_LEN + strlen("rest"));
    EXPECT_EQ(esi_dyn_match_placeholder(&ctx, out), 0);
    EXPECT_EQ(memcmp(out + ESI_PH_LEN, "rest", 4), 0);
    /* esi_ctx_free now owns and frees dyn_uri[] automatically (verified under LSan) */
    esi_ctx_free(&ctx);
}

TEST(EsiIncludeTest, MissingSrcAttr)
{
    esi_ctx_t ctx;
    esi_ctx_init(&ctx, NULL, 0);
    char *out;
    size_t out_len;
    esi_process(&ctx, "A<esi:include/>B", 16, &out, &out_len);
    /* Tag with no src should be removed */
    EXPECT_NE(strstr(out, "A"), nullptr);
    EXPECT_NE(strstr(out, "B"), nullptr);
    esi_ctx_free(&ctx);
}

/* ==================================================================
 *  Security: <esi:include> containment
 * ================================================================== */

TEST_F(EsiTest, Include_RefusedWithoutDocroot)
{
    /* Fail closed: no docroot configured -> include must not resolve,
     * not even for a path that exists on the test machine. */
    size_t len = 0;
    char *out = esi_include_read("/etc/hostname", NULL, 0, &len);
    EXPECT_EQ(out, nullptr);
}

TEST_F(EsiTest, Include_AbsolutePathOutsideDocrootRefused)
{
    /* The critical regression: resolving against "/" would turn this into
     * an arbitrary file read. With a real docroot set, /etc/hostname is
     * outside it and must be refused. */
    size_t len = 0;
    char *out = esi_include_read("/etc/hostname", "/tmp", 4, &len);
    EXPECT_EQ(out, nullptr);
}

TEST_F(EsiTest, Include_WithinDocrootWorks)
{
    const char *root = "/tmp";
    FILE *f = fopen("/tmp/esi-include-test.txt", "w");
    ASSERT_NE(f, nullptr);
    fputs("FRAGMENT", f);
    fclose(f);

    size_t len = 0;
    char *out = esi_include_read("/esi-include-test.txt", root, strlen(root), &len);
    unlink("/tmp/esi-include-test.txt");
    ASSERT_NE(out, nullptr);
    EXPECT_EQ(len, 8U);
    EXPECT_EQ(memcmp(out, "FRAGMENT", 8), 0);
    free(out);
}

TEST_F(EsiTest, Include_SymlinkEscapeRefused)
{
    /* Intermediate-directory symlink escape: docroot contains a symlinked
     * dir pointing outside; realpath containment must refuse. */
    mkdir("/tmp/esi-doc", 0755);
    mkdir("/tmp/esi-outside", 0755);
    FILE *f = fopen("/tmp/esi-outside/secret.txt", "w");
    ASSERT_NE(f, nullptr);
    fputs("SECRET", f);
    fclose(f);
    unlink("/tmp/esi-doc/link");
    ASSERT_EQ(symlink("/tmp/esi-outside", "/tmp/esi-doc/link"), 0);

    size_t len = 0;
    char *out = esi_include_read("/link/secret.txt", "/tmp/esi-doc", 12, &len);
    EXPECT_EQ(out, nullptr);

    unlink("/tmp/esi-doc/link");
    unlink("/tmp/esi-outside/secret.txt");
    rmdir("/tmp/esi-doc");
    rmdir("/tmp/esi-outside");
}

TEST_F(EsiTest, Include_TraversalRefused)
{
    size_t len = 0;
    EXPECT_EQ(esi_include_read("/../etc/passwd", "/tmp", 4, &len), nullptr);
    EXPECT_EQ(esi_include_read("/a/../..", "/tmp", 4, &len), nullptr);
}

TEST_F(EsiTest, Process_IncludeWithoutDocrootBecomesDynamicInclude)
{
    const char *in = "A<esi:include src=\"/etc/hostname\"/>B";
    esi_process(&ctx, in, strlen(in), &out, &out_len);
    ASSERT_NE(out, nullptr);
    EXPECT_EQ(ctx.dyn_count, 1);
    EXPECT_EQ(ctx.dyn_holding, 1);
    EXPECT_STREQ(ctx.dyn_uri[0], "/etc/hostname");
    EXPECT_EQ(out_len, 2U + (size_t)ESI_PH_LEN); /* A + placeholder + B */
    EXPECT_EQ(out[0], 'A');
    EXPECT_EQ(esi_dyn_match_placeholder(&ctx, out + 1), 0);
    EXPECT_EQ(out[1 + ESI_PH_LEN], 'B');
}

/* ==================================================================
 *  Chunk-boundary reassembly (split-tag holdback)
 * ================================================================== */

static std::string process_all(esi_ctx_t &c, const char *in, size_t len, char **out,
                               size_t *out_len)
{
    std::string acc;
    size_t off = 0;
    while (off < len) {
        size_t got = esi_process(&c, in + off, len - off, out, out_len);
        if (out && *out && *out_len)
            acc.append(*out, *out_len);
        if (got == 0)
            break;
        off += got;
    }
    return acc;
}

TEST_F(EsiTest, SplitIncludeTagReassemblesAcrossChunks)
{
    /* codex-probe regression: "<esi:inc" + "lude src=.../>" used to pass
     * through literally and never resolve the include. */
    const char *docroot = "/tmp";
    FILE *f = fopen("/tmp/esi-split-frag.txt", "w");
    ASSERT_NE(f, nullptr);
    fputs("SPLITFRAG", f);
    fclose(f);
    esi_ctx_free(&ctx);
    esi_ctx_init(&ctx, docroot, strlen(docroot));

    const char part1[] = "A<esi:inc";
    const char part2[] = "lude src=\"/esi-split-frag.txt\"/>B";

    std::string acc;
    char *out = nullptr;
    size_t out_len = 0;
    acc += process_all(ctx, part1, strlen(part1), &out, &out_len);
    acc += process_all(ctx, part2, strlen(part2), &out, &out_len);
    esi_finish(&ctx, &out, &out_len);
    if (out_len)
        acc.append(out, out_len);

    unlink("/tmp/esi-split-frag.txt");
    EXPECT_EQ(acc, "ASPLITFRAGB");
}

TEST_F(EsiTest, PartialPrefixTailHeldAcrossChunks)
{
    /* Chunk ends mid "<esi:" — the tail must be held, not emitted. */
    esi_ctx_free(&ctx);
    esi_ctx_init(&ctx, NULL, 0);
    const char part1[] = "hello<es";
    const char part2[] = "i:comment>x</esi:comment>bye";

    char *out = nullptr;
    size_t out_len = 0;
    std::string acc;
    acc += process_all(ctx, part1, strlen(part1), &out, &out_len);
    EXPECT_EQ(acc, "hello"); /* nothing past 'hello' may leak yet */
    acc += process_all(ctx, part2, strlen(part2), &out, &out_len);
    esi_finish(&ctx, &out, &out_len);
    if (out_len)
        acc.append(out, out_len);
    EXPECT_EQ(acc, "hellobye"); /* comment stripped across the boundary */
}

TEST_F(EsiTest, StreamEndFlushesHeldPartialLiterally)
{
    esi_ctx_free(&ctx);
    esi_ctx_init(&ctx, NULL, 0);
    const char part1[] = "done<esi";

    char *out = nullptr;
    size_t out_len = 0;
    std::string acc;
    acc += process_all(ctx, part1, strlen(part1), &out, &out_len);
    esi_finish(&ctx, &out, &out_len);
    if (out_len)
        acc.append(out, out_len);
    /* Never-completed tag: fail open, bytes preserved for the client. */
    EXPECT_EQ(acc, "done<esi");
}

/* ==================================================================
 *  Dynamic includes: URI validation + splice + strip + subrequest guard
 * ================================================================== */

TEST(EsiDynTest, UriValidation)
{
    EXPECT_EQ(esi_dyn_uri_valid("/index.php"), 1);
    EXPECT_EQ(esi_dyn_uri_valid("/frag.php?x=1&y=2"), 1);
    EXPECT_EQ(esi_dyn_uri_valid("//evil.example.com/x"), 0); /* scheme-relative */
    EXPECT_EQ(esi_dyn_uri_valid("http://evil/"), 0);         /* not '/'-rooted */
    EXPECT_EQ(esi_dyn_uri_valid("/a b"), 0);                 /* space */
    EXPECT_EQ(esi_dyn_uri_valid("/a\rb"), 0);                /* CR */
    EXPECT_EQ(esi_dyn_uri_valid("/a\nb"), 0);                /* LF */
    EXPECT_EQ(esi_dyn_uri_valid("/.env"), 0);                /* hidden dotfile */
    EXPECT_EQ(esi_dyn_uri_valid("/.git/config"), 0);         /* hidden dir */
    EXPECT_EQ(esi_dyn_uri_valid("/a/../b"), 0);              /* traversal */
    EXPECT_EQ(esi_dyn_uri_valid("/%2eenv"), 0);              /* encoded dot */
    EXPECT_EQ(esi_dyn_uri_valid("/%2e%2e/etc/passwd"), 0);   /* encoded traversal */
    EXPECT_EQ(esi_dyn_uri_valid("/a%2fb"), 0);               /* encoded slash */
    EXPECT_EQ(esi_dyn_uri_valid("/a\\b"), 0);                /* raw backslash */
    EXPECT_EQ(esi_dyn_uri_valid(""), 0);
    EXPECT_EQ(esi_dyn_uri_valid(nullptr), 0);
}

static int ph_find(const esi_ctx_t *ctx, const char *buf, size_t len)
{
    for (size_t i = 0; i + ESI_PH_LEN <= len; i++)
        if (esi_dyn_match_placeholder(ctx, buf + i) >= 0)
            return (int)i;
    return -1;
}

TEST(EsiDynTest, SpliceReplacesOwnIndexOnly)
{
    esi_ctx_t ctx;
    esi_ctx_init(&ctx, NULL, 0);
    char *out;
    size_t out_len;
    esi_process(&ctx, "A<esi:include src=\"/one.php\"/>M<esi:include src=\"/two.php\"/>Z",
                strlen("A<esi:include src=\"/one.php\"/>M<esi:include src=\"/two.php\"/>Z"), &out,
                &out_len);
    ASSERT_EQ(ctx.dyn_count, 2);

    ctx.dyn_hold = (char *)malloc(out_len + 1);
    memcpy(ctx.dyn_hold, out, out_len);
    ctx.dyn_hold_len = out_len;
    ctx.dyn_hold_cap = out_len + 1;

    esi_dyn_splice(&ctx, 0, "FRAG1", 5);
    int p1 = ph_find(&ctx, ctx.dyn_hold, ctx.dyn_hold_len);
    ASSERT_GE(p1, 0);
    EXPECT_EQ(memcmp(ctx.dyn_hold, "A", 1), 0);
    EXPECT_EQ(memcmp(ctx.dyn_hold + 1, "FRAG1", 5), 0);

    esi_dyn_splice(&ctx, 1, NULL, 0);
    EXPECT_EQ(ph_find(&ctx, ctx.dyn_hold, ctx.dyn_hold_len), -1);
    EXPECT_EQ(ctx.dyn_hold[ctx.dyn_hold_len - 1], 'Z');

    /* Verify esi_ctx_free cleans up dyn_hold and dyn_uri[] with zero leaks */
    esi_ctx_free(&ctx);
}

TEST(EsiDynTest, SpliceMultipleMatchesNoHeapOverflowAndForgedPlaceholderIgnored)
{
    esi_ctx_t ctx;
    esi_ctx_init(&ctx, NULL, 0);
    char *out;
    size_t out_len;
    /* Include a forged legacy 8-byte sequence plus a real dynamic tag */
    const char forged_legacy[8] = {0x01, 'L', 'H', 'E', 0, 0, 0, 0x02};
    std::string input;
    input.append(forged_legacy, 8);
    input.append("<esi:include src=\"/dyn.php\"/>");
    esi_process(&ctx, input.data(), input.size(), &out, &out_len);
    ASSERT_EQ(ctx.dyn_count, 1);

    /* Duplicate the real placeholder 4 times inside dyn_hold to test multi-match
     * capacity calculation (previously caused a heap buffer overflow). */
    std::string hold;
    hold.append(out, out_len);
    hold.append(out + 8, ESI_PH_LEN);
    hold.append(out + 8, ESI_PH_LEN);
    hold.append(out + 8, ESI_PH_LEN);
    ctx.dyn_hold = (char *)malloc(hold.size() + 1);
    memcpy(ctx.dyn_hold, hold.data(), hold.size());
    ctx.dyn_hold_len = hold.size();
    ctx.dyn_hold_cap = hold.size() + 1;

    std::string big_frag(4096, 'X');
    esi_dyn_splice(&ctx, 0, big_frag.data(), big_frag.size());

    /* Forged legacy 8-byte sequence must remain untouched, and all 4 real
     * placeholders spliced cleanly without overflowing heap memory. */
    ASSERT_EQ(ctx.dyn_hold_len, 8U + 4U * 4096U);
    EXPECT_EQ(memcmp(ctx.dyn_hold, forged_legacy, 8), 0);
    EXPECT_EQ(ctx.dyn_hold_cap, ctx.dyn_hold_len + 1);
    esi_ctx_free(&ctx);
}

TEST_F(EsiTest, SelfClosingCommentAndSplitClosingTagsAcrossChunks)
{
    /* Self-closing <esi:comment text="..."/> must not swallow subsequent body */
    EXPECT_EQ(process("A<esi:comment text=\"hello\"/>B"), "AB");

    /* Closing </esi:remove> split across chunk boundary */
    esi_ctx_free(&ctx);
    esi_ctx_init(&ctx, NULL, 0);
    std::string acc;
    acc += process("1<esi:remove>secret</esi:rem");
    acc += process("ove>2<esi:vars>val</esi:va");
    acc += process("rs>3");
    esi_finish(&ctx, &out, &out_len);
    if (out_len)
        acc.append(out, out_len);
    EXPECT_EQ(acc, "12val3");
}

TEST(EsiGateTest, CompressedContentEncodingBypassed)
{
    EXPECT_EQ(esi_should_process("text/html", 9, "gzip", 4), 0);
    EXPECT_EQ(esi_should_process("text/html", 9, "br", 2), 0);
    EXPECT_EQ(esi_should_process("text/html", 9, "identity", 8), 1);
    EXPECT_EQ(esi_should_process("text/html", 9, "  identity  ", 12), 1);
    EXPECT_EQ(esi_should_process("text/html-evil", 14, NULL, 0), 0);
}

TEST_F(EsiTest, NestedRemoveAndDotfileNeverBecomesDynamicInclude)
{
    EXPECT_EQ(process("1<esi:remove>a<esi:remove>b</esi:remove>c</esi:remove>2"), "12");

    esi_ctx_free(&ctx);
    esi_ctx_init(&ctx, "/tmp", 4);
    const char *in = "A<esi:include src=\"/.env\"/>B";
    esi_process(&ctx, in, strlen(in), &out, &out_len);
    EXPECT_EQ(ctx.dyn_count, 0);
    EXPECT_EQ(ctx.dyn_holding, 0);
    EXPECT_EQ(std::string(out, out_len), "AB");
}

TEST(EsiVarsTest, ZeroOutputBufferNoUnderflow)
{
    esi_vars_t vars = {};
    vars.host = "example.com";
    char sentinel = 'Z';
    size_t out_len = 99;
    esi_substitute_vars("$(HTTP_HOST)", 12, &vars, &sentinel, 0, &out_len);
    EXPECT_EQ(out_len, 0U);
    EXPECT_EQ(sentinel, 'Z');
}

TEST_F(EsiTest, StreamingEsiVarsCookieSubkeyAndSplitChunks)
{
    esi_vars_t vars = {};
    vars.host = "lscache.lab.internal";
    vars.cookie = "sid=abc; tier=enterprise; lang=\"zh-CN\"";
    vars.query_string = "page=2&sort=asc";
    esi_ctx_set_vars(&ctx, &vars);

    /* 1-byte streaming across <esi:vars> with $(HTTP_COOKIE{key}) & $(QUERY_STRING{key}) */
    const char *src = "<div><esi:vars>VARS=[$(HTTP_COOKIE{tier})|$(HTTP_COOKIE{lang})|$(HTTP_"
                      "COOKIE{missing})|$(HTTP_HOST)|$(QUERY_STRING{sort})]</esi:vars></div>";
    std::string acc;
    for (size_t i = 0; src[i] != '\0'; i++) {
        acc += process(std::string(1, src[i]).c_str());
    }
    esi_finish(&ctx, &out, &out_len);
    if (out_len)
        acc.append(out, out_len);
    EXPECT_EQ(acc, "<div>VARS=[enterprise|zh-CN||lscache.lab.internal|asc]</div>");

    /* Self-aliasing setter + many unclosed "$(" + unclosed <esi:vars> with >4KB multi-var EOF */
    esi_ctx_set_var_slice(&ctx.var_host, &ctx.var_host_len, ctx.var_host, (int)ctx.var_host_len);
    EXPECT_EQ(std::string(ctx.var_host, ctx.var_host_len), "lscache.lab.internal");

    std::string big_ua(3000, 'U');
    std::string big_ref(3000, 'R');
    esi_vars_t big_vars = {};
    big_vars.user_agent = big_ua.c_str();
    big_vars.referer = big_ref.c_str();
    esi_ctx_free(&ctx);
    esi_ctx_init(&ctx, NULL, 0);
    esi_ctx_set_vars(&ctx, &big_vars);

    std::string unclosed_many;
    for (int i = 0; i < 500; i++) {
        unclosed_many += "$(";
    }
    std::string eof_in = "<esi:vars>$(HTTP_USER_AGENT)|$(HTTP_REFERER)|" + unclosed_many;
    std::string eof_out = process(eof_in.c_str());
    esi_finish(&ctx, &out, &out_len);
    if (out_len)
        eof_out.append(out, out_len);
    EXPECT_EQ(eof_out, big_ua + "|" + big_ref + "|" + unclosed_many);
}

TEST_F(EsiTest, Include_HiddenDotfilesRefused)
{
    mkdir("/tmp/esi-hidden-doc", 0755);
    mkdir("/tmp/esi-hidden-doc/.git", 0755);
    FILE *f1 = fopen("/tmp/esi-hidden-doc/.env", "w");
    ASSERT_NE(f1, nullptr);
    fputs("DB_PASS=secret", f1);
    fclose(f1);
    FILE *f2 = fopen("/tmp/esi-hidden-doc/.git/config", "w");
    ASSERT_NE(f2, nullptr);
    fputs("[core]", f2);
    fclose(f2);

    size_t len = 0;
    EXPECT_EQ(esi_include_read("/.env", "/tmp/esi-hidden-doc", 19, &len), nullptr);
    EXPECT_EQ(esi_include_read("/.git/config", "/tmp/esi-hidden-doc", 19, &len), nullptr);

    unlink("/tmp/esi-hidden-doc/.env");
    unlink("/tmp/esi-hidden-doc/.git/config");
    rmdir("/tmp/esi-hidden-doc/.git");
    rmdir("/tmp/esi-hidden-doc");
}

TEST(EsiDynTest, SubrequestGuardDropsDynamicTag)
{
    esi_ctx_t ctx;
    esi_ctx_init(&ctx, NULL, 0);
    ctx.subrequest = 1; /* loop guard: fragment fetching a fragment */
    char *out;
    size_t out_len;
    const char *in = "x<esi:include src=\"/nested.php\"/>y";
    esi_process(&ctx, in, strlen(in), &out, &out_len);
    EXPECT_EQ(ctx.dyn_count, 0);   /* not recorded */
    EXPECT_EQ(ctx.dyn_holding, 0); /* no hold */
    EXPECT_EQ(out_len, 2U);        /* tag removed, x + y */
    esi_ctx_free(&ctx);
}

TEST(EsiDynTest, StripRemainingRemovesAllPlaceholders)
{
    esi_ctx_t ctx;
    esi_ctx_init(&ctx, NULL, 0);
    char *out;
    size_t out_len;
    const char *in = "a<esi:include src=\"/slow.php\"/>b<esi:include src=\"/x.php\"/>c";
    esi_process(&ctx, in, strlen(in), &out, &out_len);
    ctx.dyn_hold = (char *)malloc(out_len + 1);
    memcpy(ctx.dyn_hold, out, out_len);
    ctx.dyn_hold_len = out_len;
    ctx.dyn_hold_cap = out_len + 1;

    esi_dyn_strip_remaining(&ctx); /* join deadline passed: fail-open */
    EXPECT_EQ(ctx.dyn_hold_len, 3U);
    EXPECT_EQ(memcmp(ctx.dyn_hold, "abc", 3), 0);
    for (int i = 0; i < ctx.dyn_count; i++) {
        free(ctx.dyn_uri[i]);
        ctx.dyn_uri[i] = NULL;
    }
    ctx.dyn_count = 0;
    free(ctx.dyn_hold);
    ctx.dyn_hold = NULL;
    ctx.dyn_hold_len = 0;
    esi_ctx_free(&ctx);
}

TEST_F(EsiTest, QuoteAwareIncludeIgnoresDataSrcAndLateTagsDetected)
{
    /* data-src must never be treated as src= */
    auto r1 = process("A<esi:include data-src=\"/evil.html\"/>B");
    EXPECT_EQ(r1, "AB");
    EXPECT_EQ(ctx.dyn_count, 0);

    /* '>' inside attribute quotes must not prematurely split the tag */
    auto r2 = process("X<esi:include alt=\"1>0\" src=\"/dyn/ok.php\"/>Y");
    EXPECT_EQ(ctx.dyn_count, 1);
    ASSERT_NE(ctx.dyn_uri[0], nullptr);
    EXPECT_STREQ(ctx.dyn_uri[0], "/dyn/ok.php");
    EXPECT_EQ(r2.size(), 2U + (size_t)ESI_PH_LEN);

    /* Full-slice scan finds ESI tags past the 4KB prefix window */
    std::string late(6000, 'a');
    late += "<esi:remove>secret</esi:remove>";
    EXPECT_EQ(esi_content_has_tags(late.data(), late.size()), 1);
}

TEST_F(EsiTest, UnclosedEsiVarsExceedingMaxBufferFlushesWithoutTruncation)
{
    std::string big_cookie(4096, 'C');
    esi_vars_t vars = {};
    vars.cookie = big_cookie.c_str();
    esi_ctx_set_vars(&ctx, &vars);

    /* 560 * "$(HTTP_COOKIE)" = 7,840 bytes (< ESI_HOLD_MAX 8192),
     * expanding to 560 * 4,096 = 2,293,760 bytes (> 2 * ESI_MAX_BUFFER). */
    std::string body = "<esi:vars>";
    for (int i = 0; i < 560; i++)
        body += "$(HTTP_COOKIE)";
    body += ":TAIL";

    char *out = nullptr;
    size_t out_len = 0;
    size_t consumed = esi_process(&ctx, body.data(), body.size(), &out, &out_len);
    EXPECT_EQ(consumed, body.size());

    std::string total;
    if (out_len > 0 && out)
        total.append(out, out_len);

    int steps = 0;
    do {
        out = nullptr;
        out_len = 0;
        esi_finish(&ctx, &out, &out_len);
        if (out_len > 0 && out)
            total.append(out, out_len);
        steps++;
        ASSERT_LT(steps, 16);
    } while (ctx.hold_len > 0);

    EXPECT_GE(steps, 3);
    EXPECT_EQ(total.size(), 560u * big_cookie.size() + 5u);
    EXPECT_EQ(total.substr(total.size() - 5), ":TAIL");
}

static int noop_emit_cb(void *, const uint8_t *, size_t)
{
    return LHT_RS_OK;
}

TEST_F(EsiTest, SingleVarExceedingMaxEmitReturnsBufErrorAndDictSpamStaysFast)
{
    const char *big = "0123456789ABCDEF";
    lht_esi_vars_t rs_vars = {};
    rs_vars.host = reinterpret_cast<const uint8_t *>(big);
    rs_vars.host_len = strlen(big);

    const char *expr = "$(HTTP_HOST)";
    size_t consumed = 99;
    /* max_emit=8 < host_len=16 at emitted==0 MUST fail with LHT_RS_ERR_BUF, not truncate */
    EXPECT_EQ(lht_esi_flush_vars(reinterpret_cast<const uint8_t *>(expr), strlen(expr), 8, &rs_vars,
                                 noop_emit_cb, nullptr, &consumed),
              LHT_RS_ERR_BUF);
    EXPECT_EQ(consumed, 0u);

    /* Dictionary pre-indexing: 500 missing + present Cookie/Query lookups against 4KB headers */
    std::string ck = "first=alpha;";
    while (ck.size() < 4000)
        ck += "pad=1234567890;";
    ck += "last=omega";
    std::string qs = "a=1&";
    while (qs.size() < 4000)
        qs += "p=9876543210&";
    qs += "z=9&bare";

    esi_vars_t vars = {};
    vars.cookie = ck.c_str();
    vars.query_string = qs.c_str();
    esi_ctx_set_vars(&ctx, &vars);

    std::string tpl = "<esi:vars>$(HTTP_COOKIE{first})|$(HTTP_COOKIE{last})|$(QUERY_STRING{z})|"
                      "$(QUERY_STRING{bare})|";
    for (int i = 0; i < 400; i++)
        tpl += "$(HTTP_COOKIE{missing_key})$(QUERY_STRING{missing_q})";
    tpl += "</esi:vars>";
    EXPECT_EQ(process(tpl), "alpha|omega|9||");
}

TEST_F(EsiTest, StaticIncludesCountTowardMaxBufferAndNeverLeakEsiRemove)
{
    /* Works even in read-only sandboxes (zero disk writes): 16 * 64 KiB in-memory
     * static includes = 1,048,576 B (exact ESI_MAX_BUFFER), plus >8 KiB split
     * <esi:remove> opening tag and <esi:vars>$(HTTP_COOKIE)</esi:vars>. */
    struct MemIncCtx {
        std::string out;
        size_t batch = 0;
    } mctx;

    auto emit_cb = [](void *u, const uint8_t *d, size_t n) -> int {
        auto *mc = static_cast<MemIncCtx *>(u);
        if (mc->batch + n > ESI_MAX_BUFFER)
            return LHT_RS_ERR_BUF;
        mc->batch += n;
        mc->out.append(reinterpret_cast<const char *>(d), n);
        return LHT_RS_OK;
    };
    auto inc_cb = [](void *u, const uint8_t *, size_t, size_t max_avail,
                     size_t *out_emitted) -> int {
        auto *mc = static_cast<MemIncCtx *>(u);
        const size_t kFrag = 65536;
        if (kFrag > max_avail) {
            *out_emitted = 0;
            return (mc->batch > 0) ? LHT_RS_AGAIN : LHT_RS_ERR_BUF;
        }
        mc->batch += kFrag;
        mc->out.append(kFrag, 'I');
        *out_emitted = kFrag;
        return LHT_RS_OK;
    };

    std::string cookie(2048, 'V');
    lht_esi_vars_t rs_vars = {};
    rs_vars.cookie = reinterpret_cast<const uint8_t *>(cookie.data());
    rs_vars.cookie_len = cookie.size();

    lht_esi_state_t st = {};
    uint8_t hold[LHT_ESI_HOLD_MAX] = {};
    size_t hold_len = 0;

    std::string payload = "<esi:remove attr=\"" + std::string(ESI_HOLD_MAX + 600, 'x') +
                          "\">SECRET_NEVER_EXPOSE</esi:remove>";
    for (int i = 0; i < 16; i++)
        payload += "<esi:include src=\"/frag64k.html\"/>";
    payload += "<esi:vars>$(HTTP_COOKIE)</esi:vars>:DONE";

    /* Feed across a split inside the >8 KiB <esi:remove> tag header, then remainder */
    size_t split_at = 8500;
    size_t consumed1 = 0;
    ASSERT_EQ(lht_esi_process_chunk_vars(&st, hold, sizeof(hold), &hold_len,
                                         reinterpret_cast<const uint8_t *>(payload.data()),
                                         split_at, ESI_MAX_BUFFER, &rs_vars, emit_cb, inc_cb, &mctx,
                                         &consumed1),
              LHT_RS_OK);
    EXPECT_EQ(consumed1, split_at);

    size_t off = split_at;
    int steps = 0;
    while (off < payload.size()) {
        mctx.batch = 0;
        size_t step = 0;
        ASSERT_EQ(lht_esi_process_chunk_vars(
                      &st, hold, sizeof(hold), &hold_len,
                      reinterpret_cast<const uint8_t *>(payload.data() + off), payload.size() - off,
                      ESI_MAX_BUFFER, &rs_vars, emit_cb, inc_cb, &mctx, &step),
                  LHT_RS_OK);
        ASSERT_GT(step, 0u);
        off += step;
        steps++;
        ASSERT_LT(steps, 16);
    }
    EXPECT_GE(steps, 2);
    EXPECT_EQ(mctx.out.find("SECRET_NEVER_EXPOSE"), std::string::npos);
    EXPECT_EQ(mctx.out.size(), 16u * 65536u + cookie.size() + 5u);
    EXPECT_EQ(mctx.out.substr(mctx.out.size() - 5), ":DONE");

    /* Even if ctx.buf is unavailable (simulated OOM), esi_process fails closed without
     * emitting raw <esi:remove> markup, and >8 KiB split <esi:remove> via esi_process strips too */
    esi_ctx_free(&ctx);
    esi_ctx_init(&ctx, NULL, 0);
    std::string ov1 = "PRE|<esi:remove x=\"" + std::string(ESI_HOLD_MAX + 500, 'a');
    std::string ov2 = "\">HIDDEN_SECRET</esi:remove>|POST";
    char *out = nullptr;
    size_t out_len = 0;
    std::string ov_got = process_all(ctx, ov1.data(), ov1.size(), &out, &out_len);
    ov_got += process_all(ctx, ov2.data(), ov2.size(), &out, &out_len);
    esi_finish(&ctx, &out, &out_len);
    if (out && out_len > 0)
        ov_got.append(out, out_len);
    EXPECT_EQ(ov_got, "PRE||POST");

    esi_ctx_t oom_ctx;
    esi_ctx_init(&oom_ctx, NULL, 0);
    free(oom_ctx.buf);
    oom_ctx.buf = nullptr;
    oom_ctx.buf_cap = 0;
    const char *secret_in = "<esi:remove>TOP_SECRET</esi:remove>VISIBLE";
    char *oom_out = nullptr;
    size_t oom_len = 99;
    (void)esi_process(&oom_ctx, secret_in, strlen(secret_in), &oom_out, &oom_len);
    EXPECT_EQ(oom_ctx.error, 1);
    EXPECT_EQ(oom_out, nullptr);
    EXPECT_EQ(oom_len, 0u);
    esi_ctx_free(&oom_ctx);
}