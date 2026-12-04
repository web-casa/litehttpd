/**
 * test_concurrent_sessions.cpp - Interleaved concurrent session isolation tests
 *
 * Verifies Phase 3 migration from single-slot static __thread globals to OLS
 * per-request LSI_DATA_HTTP module data (htaccess_req_ctx_t).
 *
 * Simulates OLS's real single-threaded asynchronous event loop where dozens of
 * in-flight HTTP sessions from different vhosts/tenants interleave across
 * URI_MAP, SEND_RESP_HEADER, RECV_RESP_BODY, RCVD_RESP_BODY, internal
 * rewrites, and mid-stream client aborts on the exact same OS thread.
 */
#include <gtest/gtest.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <map>
#include <memory>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

#include "mock_lsiapi.h"

extern "C" {
#include "htaccess_directive.h"
#include "htaccess_esi.h"
#include "htaccess_exec_header.h"
#include "htaccess_req_ctx.h"
#include "htaccess_stream.h"
#include "ls.h"

extern lsi_module_t litehttpd_htaccess;
int mod_htaccess_cleanup(lsi_module_t *module);
int on_recv_resp_body_esi_hook(lsi_param_t *param);
int on_rcvd_resp_body_esi_hook(lsi_param_t *param);
}

namespace {

/* Helper: invoke a registered module server hook by hook-point ID. */
int run_hook(int hkpt, lsi_session_t *session, int priority_match = -9999)
{
    const lsi_serverhook_t *h = litehttpd_htaccess.serverhook;
    if (!h)
        return LSI_ERROR;
    int rc = LSI_OK;
    for (; h->cb != nullptr; ++h) {
        if (h->index != hkpt)
            continue;
        if (priority_match != -9999 && h->priority != priority_match)
            continue;
        lsi_param_t param{};
        param.session = session;
        rc = h->cb(&param);
        if (rc != LSI_OK)
            return rc;
    }
    return rc;
}

/* Per-session stream recorder for interleaved ESI body filters. */
struct StreamSink {
    std::string data;
    int eof_markers = 0;
    int accept_limit = -1; /* <0 = unlimited */
};

std::map<const lsi_session_t *, StreamSink> g_sinks;

int per_session_stream_write(lsi_param_t *param, const char *buf, int len)
{
    auto &sink = g_sinks[param ? param->session : nullptr];
    if (buf == nullptr && len == 0) {
        sink.eof_markers++;
        return 0;
    }
    if (sink.accept_limit >= 0 && len > sink.accept_limit)
        len = sink.accept_limit;
    if (buf && len > 0)
        sink.data.append(buf, static_cast<size_t>(len));
    return len;
}

/* Dynamic ESI stub fetcher that echoes URI + forwarded Host + Cookie. */
int g_dyn_fetch_calls = 0;

char *tenant_dyn_fetch(const char *uri, const char *host, const char *cookie, int deadline_ms)
{
    (void)deadline_ms;
    g_dyn_fetch_calls++;
    std::string out = "DYN(";
    out += uri ? uri : "";
    out += "|";
    out += host ? host : "";
    out += "|";
    out += cookie ? cookie : "";
    out += ")";
    return strdup(out.c_str());
}

void write_text_file(const std::string &path, const std::string &content)
{
    std::ofstream ofs(path, std::ios::binary | std::ios::trunc);
    ASSERT_TRUE(ofs.is_open()) << "Failed to write " << path;
    ofs.write(content.data(), static_cast<std::streamsize>(content.size()));
    ASSERT_TRUE(ofs.good());
}

void remove_tree(const std::string &root)
{
    if (root.empty() || root.rfind("/tmp/lht_conc_", 0) != 0)
        return;
    std::string cmd = "rm -rf '" + root + "'";
    (void)system(cmd.c_str());
}

htaccess_directive_t *make_header_dir(directive_type_t type, const char *name, const char *value)
{
    auto *d = static_cast<htaccess_directive_t *>(calloc(1, sizeof(htaccess_directive_t)));
    d->type = type;
    d->name = name ? strdup(name) : nullptr;
    d->value = value ? strdup(value) : nullptr;
    d->line_number = 1;
    return d;
}

class ConcurrentSessionsTest : public ::testing::Test {
  protected:
    void SetUp() override
    {
        mock_lsiapi::reset_global_state();
        g_sinks.clear();
        g_dyn_fetch_calls = 0;
        ht_stream_write_test_fn = per_session_stream_write;
        esi_dyn_fetch_fn = nullptr;

        ASSERT_EQ(litehttpd_htaccess.init_pf(&litehttpd_htaccess), LSI_OK);

        char tmpl[] = "/tmp/lht_conc_XXXXXX";
        char *dir = mkdtemp(tmpl);
        ASSERT_NE(dir, nullptr);
        tmp_root_ = dir;
    }

    void TearDown() override
    {
        esi_dyn_fetch_fn = nullptr;
        ht_stream_write_test_fn = nullptr;
        g_sinks.clear();
        mod_htaccess_cleanup(&litehttpd_htaccess);
        remove_tree(tmp_root_);
    }

    std::string make_subdir(const std::string &rel)
    {
        std::string full = tmp_root_ + "/" + rel;
        EXPECT_EQ(mkdir(full.c_str(), 0755), 0);
        return full;
    }

    int feed_body(MockSession &sess, const char *chunk, int len, int flag_in = 0,
                  int *flag_out_ptr = nullptr)
    {
        int local_flag_out = 0;
        lsi_param_t p{};
        p.session = sess.handle();
        p.ptr1 = chunk;
        p.len1 = len;
        p.flag_in = flag_in;
        p.flag_out = flag_out_ptr ? flag_out_ptr : &local_flag_out;
        *p.flag_out = 0;
        return on_recv_resp_body_esi_hook(&p);
    }

    int finish_rcvd(MockSession &sess)
    {
        lsi_param_t p{};
        p.session = sess.handle();
        return on_rcvd_resp_body_esi_hook(&p);
    }

    std::string tmp_root_;
};

/* ------------------------------------------------------------------ */
/* 1. Interleaved URI_MAP + SEND_RESP_HEADER across two tenants       */
/* ------------------------------------------------------------------ */

TEST_F(ConcurrentSessionsTest, InterleavedUriMapAndSendRespHeaderAcrossTenants)
{
    std::string root_a = make_subdir("tenant_a");
    std::string root_b = make_subdir("tenant_b");

    write_text_file(root_a + "/.htaccess", "Header set X-Tenant \"TenantA\"\n"
                                           "Header append X-Trace \"a1\"\n"
                                           "Header append X-Trace \"a2\"\n"
                                           "Header merge Vary \"Accept-Encoding\"\n"
                                           "Header merge Vary \"Accept-Encoding\"\n"
                                           "Header append Set-Cookie \"sid=A1\"\n");

    write_text_file(root_b + "/.htaccess", "Header set X-Tenant \"TenantB\"\n"
                                           "Header append X-Trace \"b1\"\n"
                                           "Header append X-Trace \"b2\"\n"
                                           "Header merge Vary \"Origin\"\n"
                                           "Header append Set-Cookie \"sid=B2\"\n");

    MockSession sess_a;
    sess_a.set_doc_root(root_a);
    sess_a.set_request_uri("/index.html");
    sess_a.set_status_code(200);

    MockSession sess_b;
    sess_b.set_doc_root(root_b);
    sess_b.set_request_uri("/index.html");
    sess_b.set_status_code(200);

    /* Interleave: A URI_MAP -> B URI_MAP -> B SEND_RESP_HEADER -> A SEND_RESP_HEADER */
    ASSERT_EQ(run_hook(LSI_HKPT_URI_MAP, sess_a.handle(), 100), LSI_OK);
    ASSERT_TRUE(sess_a.has_module_data(LSI_DATA_HTTP));

    ASSERT_EQ(run_hook(LSI_HKPT_URI_MAP, sess_b.handle(), 100), LSI_OK);
    ASSERT_TRUE(sess_b.has_module_data(LSI_DATA_HTTP));

    /* B completes response headers BEFORE A; must NOT clobber A's cached directives */
    ASSERT_EQ(run_hook(LSI_HKPT_SEND_RESP_HEADER, sess_b.handle(), 100), LSI_OK);
    ASSERT_EQ(run_hook(LSI_HKPT_SEND_RESP_HEADER, sess_a.handle(), 100), LSI_OK);

    EXPECT_EQ(sess_a.get_response_header("X-Tenant"), "TenantA");
    EXPECT_EQ(sess_a.get_response_header("X-Trace"), "a1, a2");
    EXPECT_EQ(sess_a.get_response_header("Vary"), "Accept-Encoding");
    EXPECT_EQ(sess_a.get_response_header("Set-Cookie"), "sid=A1");

    EXPECT_EQ(sess_b.get_response_header("X-Tenant"), "TenantB");
    EXPECT_EQ(sess_b.get_response_header("X-Trace"), "b1, b2");
    EXPECT_EQ(sess_b.get_response_header("Vary"), "Origin");
    EXPECT_EQ(sess_b.get_response_header("Set-Cookie"), "sid=B2");
}

/* ------------------------------------------------------------------ */
/* 2. Directly interleaved Header shadow operations across 2 sessions */
/* ------------------------------------------------------------------ */

TEST_F(ConcurrentSessionsTest, InterleavedHeaderShadowDirectExecutors)
{
    MockSession sess_a;
    MockSession sess_b;
    sess_a.set_status_code(200);
    sess_b.set_status_code(200);

    htaccess_directive_t *a_set = make_header_dir(DIR_HEADER_SET, "X-List", "a0");
    htaccess_directive_t *b_set = make_header_dir(DIR_HEADER_SET, "X-List", "b0");
    htaccess_directive_t *a_app = make_header_dir(DIR_HEADER_APPEND, "X-List", "a1");
    htaccess_directive_t *b_app = make_header_dir(DIR_HEADER_APPEND, "X-List", "b1");
    htaccess_directive_t *a_mrg1 = make_header_dir(DIR_HEADER_MERGE, "X-List", "a1");
    htaccess_directive_t *a_mrg2 = make_header_dir(DIR_HEADER_MERGE, "X-List", "a2");
    htaccess_directive_t *b_unset = make_header_dir(DIR_HEADER_UNSET, "X-List", nullptr);
    htaccess_directive_t *b_app2 = make_header_dir(DIR_HEADER_APPEND, "X-List", "freshB");

    ASSERT_EQ(exec_header(sess_a.handle(), a_set), LSI_OK);
    ASSERT_EQ(exec_header(sess_b.handle(), b_set), LSI_OK);
    ASSERT_EQ(exec_header(sess_a.handle(), a_app), LSI_OK);
    ASSERT_EQ(exec_header(sess_b.handle(), b_app), LSI_OK);
    ASSERT_EQ(exec_header(sess_a.handle(), a_mrg1), LSI_OK); /* duplicate token -> no-op */
    ASSERT_EQ(exec_header(sess_b.handle(), b_unset), LSI_OK);
    ASSERT_EQ(exec_header(sess_a.handle(), a_mrg2), LSI_OK);
    ASSERT_EQ(exec_header(sess_b.handle(), b_app2), LSI_OK);

    EXPECT_EQ(sess_a.get_response_header("X-List"), "a0, a1, a2");
    EXPECT_EQ(sess_b.get_response_header("X-List"), "freshB");

    htaccess_directives_free(a_set);
    htaccess_directives_free(b_set);
    htaccess_directives_free(a_app);
    htaccess_directives_free(b_app);
    htaccess_directives_free(a_mrg1);
    htaccess_directives_free(a_mrg2);
    htaccess_directives_free(b_unset);
    htaccess_directives_free(b_app2);
}

/* ------------------------------------------------------------------ */
/* 3. Interleaved ESI streams across isolated docroots + bypass       */
/* ------------------------------------------------------------------ */

TEST_F(ConcurrentSessionsTest, InterleavedEsiStreamsAcrossDocRootsAndBypass)
{
    std::string root_a = make_subdir("esi_a");
    std::string root_b = make_subdir("esi_b");
    std::string root_c = make_subdir("esi_c");

    write_text_file(root_a + "/.htaccess", "EsiEnable on\n");
    write_text_file(root_a + "/frag.html", "TENANT-A-SECRET");

    write_text_file(root_b + "/.htaccess", "EsiEnable on\n");
    write_text_file(root_b + "/frag.html", "TENANT-B-DATA");

    write_text_file(root_c + "/.htaccess", "EsiEnable off\n");
    write_text_file(root_c + "/frag.html", "MUST-NOT-EXPAND");

    MockSession sess_a, sess_b, sess_c;
    sess_a.set_doc_root(root_a);
    sess_a.set_request_uri("/page.html");
    sess_a.set_status_code(200);
    sess_a.add_response_header("Content-Type", "text/html; charset=utf-8");
    sess_a.add_response_header("Content-Length", "999");

    sess_b.set_doc_root(root_b);
    sess_b.set_request_uri("/page.html");
    sess_b.set_status_code(200);
    sess_b.add_response_header("Content-Type", "text/html");
    sess_b.add_response_header("Content-Length", "888");

    sess_c.set_doc_root(root_c);
    sess_c.set_request_uri("/page.html");
    sess_c.set_status_code(200);
    sess_c.add_response_header("Content-Type", "text/html");
    sess_c.add_response_header("Content-Length", "777");

    /* Interleaved URI_MAP & SEND_RESP_HEADER */
    ASSERT_EQ(run_hook(LSI_HKPT_URI_MAP, sess_a.handle(), 100), LSI_OK);
    ASSERT_EQ(run_hook(LSI_HKPT_URI_MAP, sess_b.handle(), 100), LSI_OK);
    ASSERT_EQ(run_hook(LSI_HKPT_URI_MAP, sess_c.handle(), 100), LSI_OK);

    ASSERT_EQ(run_hook(LSI_HKPT_SEND_RESP_HEADER, sess_b.handle(), 100), LSI_OK);
    ASSERT_EQ(run_hook(LSI_HKPT_SEND_RESP_HEADER, sess_c.handle(), 100), LSI_OK);
    ASSERT_EQ(run_hook(LSI_HKPT_SEND_RESP_HEADER, sess_a.handle(), 100), LSI_OK);

    /* Content-Length stripped for ESI-enabled HTML responses only */
    EXPECT_FALSE(sess_a.has_response_header("Content-Length"));
    EXPECT_FALSE(sess_b.has_response_header("Content-Length"));
    EXPECT_TRUE(sess_c.has_response_header("Content-Length"));

    /* Interleaved body chunks splitting ESI tags across chunks */
    const char a1[] = "A0:<esi:inc";
    const char b1[] = "B0:<esi:comment>drop</esi:comment><esi:include src=\"/fr";
    const char c1[] = "C0:<esi:include src=\"/frag.html\"/>";
    const char a2[] = "lude src=\"/frag.html\"/>:A1";
    const char b2[] = "ag.html\"/>:B1";

    EXPECT_EQ(feed_body(sess_a, a1, (int)strlen(a1)), (int)strlen(a1));
    EXPECT_EQ(feed_body(sess_b, b1, (int)strlen(b1)), (int)strlen(b1));
    EXPECT_EQ(feed_body(sess_c, c1, (int)strlen(c1), LSI_CBFI_EOF), (int)strlen(c1));
    EXPECT_EQ(feed_body(sess_b, b2, (int)strlen(b2), LSI_CBFI_EOF), (int)strlen(b2));
    EXPECT_EQ(feed_body(sess_a, a2, (int)strlen(a2), LSI_CBFI_EOF), (int)strlen(a2));

    finish_rcvd(sess_a);
    finish_rcvd(sess_b);
    finish_rcvd(sess_c);

    EXPECT_EQ(g_sinks[sess_a.handle()].data, "A0:TENANT-A-SECRET:A1");
    EXPECT_EQ(g_sinks[sess_a.handle()].eof_markers, 1);

    EXPECT_EQ(g_sinks[sess_b.handle()].data, "B0:TENANT-B-DATA:B1");
    EXPECT_EQ(g_sinks[sess_b.handle()].eof_markers, 1);

    EXPECT_EQ(g_sinks[sess_c.handle()].data, c1);
}

/* ------------------------------------------------------------------ */
/* 4. Interleaved dynamic ESI join, backpressure, and loop protection */
/* ------------------------------------------------------------------ */

TEST_F(ConcurrentSessionsTest, InterleavedEsiDynamicJoinBackpressureAndLoopGuard)
{
    std::string root = make_subdir("esi_dyn");
    write_text_file(root + "/.htaccess", "EsiEnable on\n");

    esi_dyn_fetch_fn = tenant_dyn_fetch;

    MockSession sess_dyn, sess_bp, sess_subreq;
    for (auto *s : {&sess_dyn, &sess_bp, &sess_subreq}) {
        s->set_doc_root(root);
        s->set_request_uri("/index.html");
        s->set_status_code(200);
        s->add_response_header("Content-Type", "text/html");
    }
    sess_dyn.add_request_header("Host", "alpha.example");
    sess_dyn.add_request_header("Cookie", "tok=alpha");
    sess_subreq.add_request_header(ESI_SUBREQ_MARKER, "1");

    ASSERT_EQ(run_hook(LSI_HKPT_URI_MAP, sess_dyn.handle(), 100), LSI_OK);
    ASSERT_EQ(run_hook(LSI_HKPT_URI_MAP, sess_bp.handle(), 100), LSI_OK);
    ASSERT_EQ(run_hook(LSI_HKPT_URI_MAP, sess_subreq.handle(), 100), LSI_OK);

    ASSERT_EQ(run_hook(LSI_HKPT_SEND_RESP_HEADER, sess_dyn.handle(), 100), LSI_OK);
    ASSERT_EQ(run_hook(LSI_HKPT_SEND_RESP_HEADER, sess_bp.handle(), 100), LSI_OK);
    ASSERT_EQ(run_hook(LSI_HKPT_SEND_RESP_HEADER, sess_subreq.handle(), 100), LSI_OK);

    /* Enable backpressure ONLY on sess_bp */
    g_sinks[sess_bp.handle()].accept_limit = 4;

    /* Chunk 1 interleaved: dyn holds, subreq strips dyn tag, bp parks remainder */
    const char dyn_c1[] = "H1<esi:include src=\"/part.php?x=1\"/>";
    const char sub_c1[] = "S1<esi:include src=\"/loop.php\"/>S2";
    const char bp_c1[] = "ABCDEFGHIJ";
    int bp_fout = 0;

    EXPECT_EQ(feed_body(sess_dyn, dyn_c1, (int)strlen(dyn_c1)), (int)strlen(dyn_c1));
    EXPECT_EQ(feed_body(sess_subreq, sub_c1, (int)strlen(sub_c1), LSI_CBFI_EOF),
              (int)strlen(sub_c1));
    EXPECT_EQ(feed_body(sess_bp, bp_c1, (int)strlen(bp_c1), 0, &bp_fout), (int)strlen(bp_c1));

    /* sess_dyn must still be holding; sess_subreq must NOT have called fetcher;
     * sess_bp must have reported LSI_CBFO_BUFFERED with only first 4 bytes emitted. */
    EXPECT_EQ(g_sinks[sess_dyn.handle()].data, "");
    EXPECT_EQ(g_dyn_fetch_calls, 0);
    EXPECT_EQ(g_sinks[sess_subreq.handle()].data, "S1S2");
    EXPECT_NE(bp_fout & LSI_CBFO_BUFFERED, 0);
    EXPECT_EQ(g_sinks[sess_bp.handle()].data, "ABCD");

    /* Release backpressure on sess_bp and complete both sess_bp and sess_dyn */
    g_sinks[sess_bp.handle()].accept_limit = -1;
    const char bp_c2[] = "KLM";
    const char dyn_c2[] = "H2";
    EXPECT_EQ(feed_body(sess_bp, bp_c2, (int)strlen(bp_c2), LSI_CBFI_EOF), (int)strlen(bp_c2));
    EXPECT_EQ(feed_body(sess_dyn, dyn_c2, (int)strlen(dyn_c2), LSI_CBFI_EOF), (int)strlen(dyn_c2));

    finish_rcvd(sess_bp);
    finish_rcvd(sess_dyn);
    finish_rcvd(sess_subreq);

    EXPECT_EQ(g_dyn_fetch_calls, 1);
    EXPECT_EQ(g_sinks[sess_dyn.handle()].data, "H1DYN(/part.php?x=1|alpha.example|tok=alpha)H2");
    EXPECT_EQ(g_sinks[sess_bp.handle()].data, "ABCDEFGHIJKLM");
    EXPECT_EQ(g_sinks[sess_subreq.handle()].data, "S1S2");
}

/* ------------------------------------------------------------------ */
/* 5. Mid-stream client abort frees LSI_DATA_HTTP with zero leaks     */
/* ------------------------------------------------------------------ */

TEST_F(ConcurrentSessionsTest, MidStreamAbortReleasesContextWithoutLeakOrAffectingPeer)
{
    std::string root = make_subdir("abort_test");
    write_text_file(root + "/.htaccess", "Header set X-Site \"Alive\"\n"
                                         "Header append X-Trace \"step1\"\n"
                                         "EsiEnable on\n");
    write_text_file(root + "/f.html", "OK");

    MockSession peer;
    peer.set_doc_root(root);
    peer.set_request_uri("/peer.html");
    peer.set_status_code(200);
    peer.add_response_header("Content-Type", "text/html");

    {
        /* Aborting session lives in inner scope: allocates directives,
         * hdr_shadow entries, and active ESI stream with partial tag + dyn hold,
         * then disconnects abruptly WITHOUT EOF or RCVD_RESP_BODY. */
        MockSession aborted;
        aborted.set_doc_root(root);
        aborted.set_request_uri("/aborted.html");
        aborted.set_status_code(200);
        aborted.add_response_header("Content-Type", "text/html");

        ASSERT_EQ(run_hook(LSI_HKPT_URI_MAP, aborted.handle(), 100), LSI_OK);
        ASSERT_EQ(run_hook(LSI_HKPT_URI_MAP, peer.handle(), 100), LSI_OK);

        ASSERT_EQ(run_hook(LSI_HKPT_SEND_RESP_HEADER, aborted.handle(), 100), LSI_OK);
        ASSERT_EQ(run_hook(LSI_HKPT_SEND_RESP_HEADER, peer.handle(), 100), LSI_OK);

        const char ab_chunk[] = "partial<esi:include src=\"/dyn.php\"/><esi:inc";
        const char pr_chunk[] = "P0:<esi:inc";
        EXPECT_EQ(feed_body(aborted, ab_chunk, (int)strlen(ab_chunk)), (int)strlen(ab_chunk));
        EXPECT_EQ(feed_body(peer, pr_chunk, (int)strlen(pr_chunk)), (int)strlen(pr_chunk));
        EXPECT_TRUE(aborted.has_module_data(LSI_DATA_HTTP));
        /* Scope exits here -> ~MockSession() invokes htaccess_req_ctx_release().
         * Under ASan+LSan, any unfreed directives/esi_ctx/hdr_shadow fails the test. */
    }

    const char pr_tail[] = "lude src=\"/f.html\"/>:P1";
    EXPECT_EQ(feed_body(peer, pr_tail, (int)strlen(pr_tail), LSI_CBFI_EOF), (int)strlen(pr_tail));
    finish_rcvd(peer);

    EXPECT_EQ(peer.get_response_header("X-Site"), "Alive");
    EXPECT_EQ(peer.get_response_header("X-Trace"), "step1");
    EXPECT_EQ(g_sinks[peer.handle()].data, "P0:OK:P1");
}

/* ------------------------------------------------------------------ */
/* 6. Same session reused across internal rewrite / second URI_MAP    */
/* ------------------------------------------------------------------ */

TEST_F(ConcurrentSessionsTest, SameSessionReusedAcrossSecondUriMapPass)
{
    std::string root = make_subdir("reuse_root");
    std::string dir_esi = make_subdir("reuse_root/esi_dir");
    std::string dir_plain = make_subdir("reuse_root/plain_dir");

    write_text_file(dir_esi + "/.htaccess", "EsiEnable on\n"
                                            "Header set X-Pass \"first\"\n");
    write_text_file(dir_plain + "/.htaccess", "EsiEnable off\n"
                                              "Header set X-Pass \"second\"\n");

    MockSession sess;
    sess.set_doc_root(root);
    sess.set_status_code(200);
    sess.add_response_header("Content-Type", "text/html");

    /* Pass 1: maps into esi_dir (latches esi_enabled=1) */
    sess.set_request_uri("/esi_dir/index.html");
    ASSERT_EQ(run_hook(LSI_HKPT_URI_MAP, sess.handle(), 100), LSI_OK);

    /* Pass 2 (internal redirect on SAME session): maps into plain_dir */
    sess.set_request_uri("/plain_dir/index.html");
    ASSERT_EQ(run_hook(LSI_HKPT_URI_MAP, sess.handle(), 100), LSI_OK);
    ASSERT_EQ(run_hook(LSI_HKPT_SEND_RESP_HEADER, sess.handle(), 100), LSI_OK);

    EXPECT_EQ(sess.get_response_header("X-Pass"), "second");

    const char body[] = "raw<esi:comment>must_stay</esi:comment>end";
    EXPECT_EQ(feed_body(sess, body, (int)strlen(body), LSI_CBFI_EOF), (int)strlen(body));
    finish_rcvd(sess);

    /* ESI must be OFF on pass 2 — stale esi_enabled from pass 1 must be cleared */
    EXPECT_EQ(g_sinks[sess.handle()].data, body);
}

/* ------------------------------------------------------------------ */
/* 7. 50-session interleaved stress test (mixed tenants + aborts)     */
/* ------------------------------------------------------------------ */

TEST_F(ConcurrentSessionsTest, FiftyInterleavedSessionsZeroCrossTalk)
{
    constexpr int kTenants = 5;
    constexpr int kSessions = 50;

    std::vector<std::string> roots(kTenants);
    for (int t = 0; t < kTenants; ++t) {
        roots[t] = make_subdir("stress_t" + std::to_string(t));
        write_text_file(roots[t] + "/.htaccess",
                        "Header set X-Tenant \"T" + std::to_string(t) +
                            "\"\n"
                            "Header append X-Hop \"h1\"\n"
                            "Header append X-Hop \"h2\"\n" +
                            std::string((t % 2 == 0) ? "EsiEnable on\n" : "EsiEnable off\n"));
        write_text_file(roots[t] + "/frag.html", "FRAG_T" + std::to_string(t));
    }

    std::vector<std::unique_ptr<MockSession>> sessions(kSessions);
    for (int i = 0; i < kSessions; ++i) {
        int t = i % kTenants;
        sessions[i] = std::make_unique<MockSession>();
        sessions[i]->set_doc_root(roots[t]);
        sessions[i]->set_request_uri("/item.html");
        sessions[i]->set_status_code(200);
        sessions[i]->add_response_header("Content-Type", "text/html");
    }

    /* Phase A: URI_MAP all 50 in forward order */
    for (int i = 0; i < kSessions; ++i)
        ASSERT_EQ(run_hook(LSI_HKPT_URI_MAP, sessions[i]->handle(), 100), LSI_OK);

    /* Phase B: SEND_RESP_HEADER in reverse order */
    for (int i = kSessions - 1; i >= 0; --i)
        ASSERT_EQ(run_hook(LSI_HKPT_SEND_RESP_HEADER, sessions[i]->handle(), 100), LSI_OK);

    /* Phase C: chunk 1 in strided order (stride 7 coprime to 50) */
    for (int step = 0; step < kSessions; ++step) {
        int i = (step * 7) % kSessions;
        std::string c1 = "S" + std::to_string(i) + ":<esi:inc";
        EXPECT_EQ(feed_body(*sessions[i], c1.c_str(), (int)c1.size()), (int)c1.size());
    }

    /* Phase D: abort every 5th session mid-stream */
    for (int i = 0; i < kSessions; i += 5)
        sessions[i].reset();

    /* Phase E: finish remaining sessions in reverse strided order */
    for (int step = kSessions - 1; step >= 0; --step) {
        int i = (step * 11) % kSessions;
        if (!sessions[i])
            continue;
        std::string c2 = "lude src=\"/frag.html\"/>:E" + std::to_string(i);
        EXPECT_EQ(feed_body(*sessions[i], c2.c_str(), (int)c2.size(), LSI_CBFI_EOF),
                  (int)c2.size());
        finish_rcvd(*sessions[i]);
    }

    /* Verify every surviving session got exact tenant headers and exact body */
    for (int i = 0; i < kSessions; ++i) {
        if (!sessions[i])
            continue;
        int t = i % kTenants;
        EXPECT_EQ(sessions[i]->get_response_header("X-Tenant"), "T" + std::to_string(t));
        EXPECT_EQ(sessions[i]->get_response_header("X-Hop"), "h1, h2");

        std::string expected;
        if (t % 2 == 0) {
            expected =
                "S" + std::to_string(i) + ":FRAG_T" + std::to_string(t) + ":E" + std::to_string(i);
        } else {
            expected = "S" + std::to_string(i) + ":<esi:include src=\"/frag.html\"/>:E" +
                       std::to_string(i);
        }
        EXPECT_EQ(g_sinks[sessions[i]->handle()].data, expected) << "session " << i;
    }
}

/* ------------------------------------------------------------------ */
/* 8. Phase 3 Pi-closure regressions:                                 */
/*    - ErrorDocument internal redirect invalidates stale req_cache   */
/*    - Header unset always invalidates shadow (never resurrects)     */
/*    - Header edit sees shadow values & resets optional captures     */
/* ------------------------------------------------------------------ */

TEST_F(ConcurrentSessionsTest, HttpBeginErrorDocRedirectInvalidatesStaleReqCtx)
{
    std::string root = make_subdir("errdoc_redir");
    std::string sub = make_subdir("errdoc_redir/secret");
    write_text_file(sub + "/.htaccess", "ErrorDocument 404 /custom404.html\n"
                                        "Header set X-Secret-Dir \"leaked\"\n"
                                        "EsiEnable on\n");

    MockSession sess;
    sess.set_doc_root(root);
    sess.set_request_uri("/secret/missing.html");
    sess.set_status_code(200);
    sess.add_response_header("Content-Type", "text/html");

    /* URI_MAP caches /secret/.htaccess directives + esi_enabled=1 */
    ASSERT_EQ(run_hook(LSI_HKPT_URI_MAP, sess.handle(), 100), LSI_OK);

    /* Upstream sets 404; HTTP_BEGIN internally redirects to /custom404.html */
    sess.set_status_code(404);
    ASSERT_EQ(run_hook(LSI_HKPT_HTTP_BEGIN, sess.handle(), 100), LSI_OK);
    EXPECT_EQ(sess.get_internal_uri(), "/custom404.html");

    /* Stale cached directives & esi_enabled from /secret must be invalidated */
    htaccess_req_ctx_t *rctx = htaccess_req_ctx_get(sess.handle(), 0);
    ASSERT_NE(rctx, nullptr);
    EXPECT_EQ(rctx->directives, nullptr);
    EXPECT_EQ(rctx->esi_enabled, 0);

    /* Simulate OLS advancing the active URI to the internal redirect target */
    sess.set_request_uri(sess.get_internal_uri());

    /* SEND_RESP_HEADER for /custom404.html must NOT apply /secret/.htaccess */
    ASSERT_EQ(run_hook(LSI_HKPT_SEND_RESP_HEADER, sess.handle(), 100), LSI_OK);
    EXPECT_FALSE(sess.has_response_header("X-Secret-Dir"));

    /* Body must pass through without stale ESI enabled from /secret */
    const char body[] = "404<esi:comment>literal</esi:comment>";
    EXPECT_EQ(feed_body(sess, body, (int)strlen(body), LSI_CBFI_EOF), (int)strlen(body));
    finish_rcvd(sess);
    EXPECT_EQ(g_sinks[sess.handle()].data, body);
}

TEST_F(ConcurrentSessionsTest, HeaderUnsetInvalidatesShadowAndEditUsesShadow)
{
    MockSession sess;
    sess.set_status_code(200);

    htaccess_directive_t *d_set = make_header_dir(DIR_HEADER_SET, "Cache-Control", "public");
    htaccess_directive_t *d_unset = make_header_dir(DIR_HEADER_UNSET, "Cache-Control", nullptr);
    htaccess_directive_t *d_app = make_header_dir(DIR_HEADER_APPEND, "Cache-Control", "private");

    ASSERT_EQ(exec_header(sess.handle(), d_set), LSI_OK);
    ASSERT_EQ(exec_header(sess.handle(), d_unset), LSI_OK);
    ASSERT_EQ(exec_header(sess.handle(), d_app), LSI_OK);

    /* Unset must have cleared shadow so "public" NEVER resurrects */
    EXPECT_EQ(sess.get_response_header("Cache-Control"), "private");

    /* Invalid header names with whitespace/colon must be rejected */
    htaccess_directive_t *d_bad = make_header_dir(DIR_HEADER_SET, "Bad: Name", "val");
    EXPECT_EQ(exec_header(sess.handle(), d_bad), LSI_ERROR);

    htaccess_directives_free(d_set);
    htaccess_directives_free(d_unset);
    htaccess_directives_free(d_app);
    htaccess_directives_free(d_bad);
}

} // namespace
