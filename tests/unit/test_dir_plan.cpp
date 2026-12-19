/**
 * test_dir_plan.cpp - Unit tests for v3.0.0 immutable refcounted dir_plan_t,
 * feature_mask, Early->Main handoff, reentrant scratch arena, per-request <If>
 * latch storage, short-TTL stat/negative cache, symlink hardening, and CL9 epoch.
 */
#include <gtest/gtest.h>

#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>
#include <vector>

#include "mock_lsiapi.h"

extern "C" {
#include "../../src/mod_htaccess_internal.h"
#include "htaccess_parser.h"
extern lsi_module_t MNAME;
int mod_htaccess_cleanup(lsi_module_t *module);
void lht_test_set_fake_org_uri(const char *uri);
}

namespace fs = std::filesystem;

namespace {

static std::string make_temp_dir(const char *prefix)
{
    std::string tmpl = std::string("/tmp/") + prefix + "_XXXXXX";
    std::vector<char> buf(tmpl.begin(), tmpl.end());
    buf.push_back('\0');
    char *res = mkdtemp(buf.data());
    return res ? std::string(res) : std::string();
}

static bool write_file(const std::string &path, const std::string &content)
{
    std::ofstream ofs(path, std::ios::binary | std::ios::trunc);
    if (!ofs)
        return false;
    ofs.write(content.data(), static_cast<std::streamsize>(content.size()));
    return ofs.good();
}

static void rm_tree(const std::string &path)
{
    if (path.empty())
        return;
    std::error_code ec;
    fs::remove_all(path, ec);
}

static lsi_callback_pf find_uri_map_cb(bool early)
{
    for (const lsi_serverhook_t *h = MNAME.serverhook; h && h->cb; ++h) {
        if (h->index != LSI_HKPT_URI_MAP)
            continue;
        if (early && h->priority < LSI_HOOK_FIRST)
            return h->cb;
        if (!early && h->priority > LSI_HOOK_NORMAL)
            return h->cb;
    }
    return nullptr;
}

static lsi_callback_pf find_rcvd_resp_cb()
{
    for (const lsi_serverhook_t *h = MNAME.serverhook; h && h->cb; ++h) {
        if (h->index == LSI_HKPT_RCVD_RESP_HEADER)
            return h->cb;
    }
    return nullptr;
}

static lsi_callback_pf find_send_resp_cb()
{
    for (const lsi_serverhook_t *h = MNAME.serverhook; h && h->cb; ++h) {
        if (h->index == LSI_HKPT_SEND_RESP_HEADER)
            return h->cb;
    }
    return nullptr;
}

struct ScopedEnv {
    std::string name;
    bool had_old = false;
    std::string old_val;

    ScopedEnv(const char *k, const char *v) : name(k)
    {
        const char *prev = getenv(k);
        if (prev) {
            had_old = true;
            old_val = prev;
        }
        if (v)
            setenv(k, v, 1);
        else
            unsetenv(k);
    }

    ~ScopedEnv()
    {
        if (had_old)
            setenv(name.c_str(), old_val.c_str(), 1);
        else
            unsetenv(name.c_str());
    }
};

class DirPlanTest : public ::testing::Test {
  protected:
    void SetUp() override
    {
        mock_lsiapi::reset_global_state();
        lht_metrics_reset_for_test();
        htaccess_dir_plan_cache_clear();
        htaccess_dir_plan_cache_set_limits_for_test(LHT_PLAN_CACHE_MAX_ENTRIES,
                                                    LHT_PLAN_CACHE_MAX_BYTES);
        ASSERT_EQ(MNAME.init_pf(&MNAME), LSI_OK);
        unsetenv("HTACCESS_STAT_CACHE_TTL_MS");
        unsetenv("HTACCESS_ACCESS_FILENAME");
        unsetenv("HTACCESS_VHROOT");
        unsetenv("LITEHTTPD_POLICY_SIGNING");
        root_ = make_temp_dir("lht_dirplan");
        ASSERT_FALSE(root_.empty());
    }

    void TearDown() override
    {
        htaccess_dir_plan_cache_set_limits_for_test(LHT_PLAN_CACHE_MAX_ENTRIES,
                                                    LHT_PLAN_CACHE_MAX_BYTES);
        htaccess_dir_plan_cache_clear();
        lht_scratch_thread_cleanup();
        mod_htaccess_cleanup(&MNAME);
        unsetenv("HTACCESS_STAT_CACHE_TTL_MS");
        unsetenv("HTACCESS_ACCESS_FILENAME");
        unsetenv("HTACCESS_VHROOT");
        unsetenv("LITEHTTPD_POLICY_SIGNING");
        lht_metrics_reset_for_test();
        rm_tree(root_);
    }

    std::string root_;
};

static int count_directives_of_type(const htaccess_directive_t *head, directive_type_t t)
{
    int n = 0;
    for (const htaccess_directive_t *d = head; d; d = d->next) {
        if (d->type == t)
            n++;
    }
    return n;
}

/* 1. Multi-vhost same doc_root isolation */
TEST_F(DirPlanTest, MultiVhostSameDocRootIsolation)
{
    ASSERT_TRUE(write_file(root_ + "/.htaccess", "Header set X-Test 1\nSetEnv FOO bar\n"));
    ASSERT_TRUE(write_file(root_ + "/.custom_ht", "Header set X-Alt 2\n"));

    MockSession s1;
    s1.set_doc_root(root_);
    s1.add_env_var("HTACCESS_VHOST_ID", "vhost-a.example");
    s1.add_env_var("HTACCESS_ALLOW_OVERRIDE", "All");

    MockSession s2;
    s2.set_doc_root(root_);
    s2.add_env_var("HTACCESS_VHOST_ID", "vhost-b.example");
    s2.add_env_var("HTACCESS_ALLOW_OVERRIDE", "FileInfo");

    MockSession s3;
    s3.set_doc_root(root_);
    s3.add_env_var("HTACCESS_VHOST_ID", "vhost-b.example");
    s3.add_env_var("HTACCESS_ALLOW_OVERRIDE", "None");
    s3.add_env_var("HTACCESS_ALLOW_OVERRIDE_LIST", "SetEnv");

    int err = 0;
    const htaccess_dir_plan_t *p1 =
        htaccess_dirwalk_plan_get(s1.handle(), root_.c_str(), root_.c_str(), &err);
    ASSERT_EQ(err, 0);
    ASSERT_NE(p1, nullptr);

    const htaccess_dir_plan_t *p2 =
        htaccess_dirwalk_plan_get(s2.handle(), root_.c_str(), root_.c_str(), &err);
    ASSERT_EQ(err, 0);
    ASSERT_NE(p2, nullptr);

    const htaccess_dir_plan_t *p3 =
        htaccess_dirwalk_plan_get(s3.handle(), root_.c_str(), root_.c_str(), &err);
    ASSERT_EQ(err, 0);
    ASSERT_NE(p3, nullptr);

    EXPECT_NE(p1, p2);
    EXPECT_NE(p2, p3);
    EXPECT_NE(p1->ctx_hash, p2->ctx_hash);
    EXPECT_EQ(count_directives_of_type(p1->directives, DIR_HEADER_SET), 1);
    EXPECT_EQ(count_directives_of_type(p1->directives, DIR_SETENV), 1);
    EXPECT_EQ(count_directives_of_type(p3->directives, DIR_HEADER_SET), 0);
    EXPECT_EQ(count_directives_of_type(p3->directives, DIR_SETENV), 1);

    /* Different AccessFileName must isolate plan key. */
    const htaccess_dir_plan_t *p4 = nullptr;
    {
        ScopedEnv af("HTACCESS_ACCESS_FILENAME", ".custom_ht");
        p4 = htaccess_dirwalk_plan_get(s1.handle(), root_.c_str(), root_.c_str(), &err);
        ASSERT_EQ(err, 0);
        ASSERT_NE(p4, nullptr);
        EXPECT_NE(p4, p1);
        ASSERT_NE(p4->directives, nullptr);
        EXPECT_STREQ(p4->directives->name, "X-Alt");
    }

    /* Different PolicySignMode must isolate plan key (and missing sig fails closed). */
    {
        ScopedEnv sm("LITEHTTPD_POLICY_SIGNING", "verify");
        int s_err = 0;
        const htaccess_dir_plan_t *p5 =
            htaccess_dirwalk_plan_get(s1.handle(), root_.c_str(), root_.c_str(), &s_err);
        EXPECT_NE(s_err, 0);
        EXPECT_EQ(p5, nullptr);
    }

    htaccess_dir_plan_release(p4);
    htaccess_dir_plan_release(p3);
    htaccess_dir_plan_release(p2);
    htaccess_dir_plan_release(p1);
}

/* 2. Refcount safety under cache eviction (verified under ASan/LSan) */
TEST_F(DirPlanTest, RefcountSafetyUnderCacheEviction)
{
    htaccess_dir_plan_cache_set_limits_for_test(2, LHT_PLAN_CACHE_MAX_BYTES);

    std::vector<std::string> dirs;
    for (int i = 0; i < 6; i++) {
        std::string d = root_ + "/d" + std::to_string(i);
        ASSERT_EQ(mkdir(d.c_str(), 0755), 0);
        ASSERT_TRUE(write_file(d + "/.htaccess", "Header set X-Dir " + std::to_string(i) + "\n"));
        dirs.push_back(d);
    }

    MockSession s;
    s.set_doc_root(root_);

    int err = 0;
    const htaccess_dir_plan_t *pinned =
        htaccess_dirwalk_plan_get(s.handle(), root_.c_str(), dirs[0].c_str(), &err);
    ASSERT_EQ(err, 0);
    ASSERT_NE(pinned, nullptr);
    EXPECT_EQ(htaccess_dir_plan_refcount_for_test(pinned), 2u); /* cache + caller */

    for (int i = 1; i < 6; i++) {
        const htaccess_dir_plan_t *tmp =
            htaccess_dirwalk_plan_get(s.handle(), root_.c_str(), dirs[i].c_str(), &err);
        ASSERT_EQ(err, 0);
        ASSERT_NE(tmp, nullptr);
        htaccess_dir_plan_release(tmp);
    }

    EXPECT_LE(htaccess_dir_plan_cache_count(), 2u);
    /* Pinned plan was evicted from cache, yet caller still owns refcount == 1. */
    EXPECT_EQ(htaccess_dir_plan_refcount_for_test(pinned), 1u);
    ASSERT_NE(pinned->directives, nullptr);
    EXPECT_STREQ(pinned->directives->value, "0");

    htaccess_dir_plan_release(pinned);
}

/* 3. Early -> Main handoff match & mismatch */
TEST_F(DirPlanTest, EarlyToMainHandoffMatchAndMismatch)
{
    ASSERT_TRUE(write_file(root_ + "/.htaccess", "Header set X-Handoff ok\n"));
    lsi_callback_pf early_cb = find_uri_map_cb(true);
    lsi_callback_pf main_cb = find_uri_map_cb(false);
    ASSERT_NE(early_cb, nullptr);
    ASSERT_NE(main_cb, nullptr);

    /* Match case: Early -> Main increments dir_plan_hits_total without touching stat cache */
    {
        MockSession s;
        s.set_doc_root(root_);
        s.set_request_uri("/hello.txt");
        lsi_param_t p{};
        p.session = s.handle();
        ASSERT_EQ(early_cb(&p), LSI_OK);
        htaccess_req_ctx_t *rctx = htaccess_req_ctx_get(s.handle(), 0);
        ASSERT_NE(rctx, nullptr);
        EXPECT_EQ(rctx->early_handoff_valid, 1);

        uint64_t plan_hits_before = LHT_METRICS_LOAD(dir_plan_hits_total);
        uint64_t stat_hits_before = LHT_METRICS_LOAD(stat_cache_hits_total);
        ASSERT_EQ(main_cb(&p), LSI_OK);
        EXPECT_EQ(LHT_METRICS_LOAD(dir_plan_hits_total), plan_hits_before + 1u);
        EXPECT_EQ(LHT_METRICS_LOAD(stat_cache_hits_total), stat_hits_before);
        EXPECT_EQ(rctx->early_handoff_valid, 0);
    }

    /* Mismatch 1: URI mutated between Early and Main (e.g., ModSecurity) -> re-lookup */
    {
        MockSession s;
        s.set_doc_root(root_);
        s.set_request_uri("/before");
        lsi_param_t p{};
        p.session = s.handle();
        ASSERT_EQ(early_cb(&p), LSI_OK);
        s.set_request_uri("/after");
        uint64_t stat_hits_before = LHT_METRICS_LOAD(stat_cache_hits_total);
        ASSERT_EQ(main_cb(&p), LSI_OK);
        EXPECT_EQ(LHT_METRICS_LOAD(stat_cache_hits_total), stat_hits_before + 1u);
    }

    /* Mismatch 2: policy_epoch bumped between Early and Main -> handoff rejected & re-walked */
    {
        MockSession s;
        s.set_doc_root(root_);
        s.set_request_uri("/epoch-check");
        lsi_param_t p{};
        p.session = s.handle();
        ASSERT_EQ(early_cb(&p), LSI_OK);
        (void)lht_metrics_policy_epoch_bump();
        uint64_t stat_hits_before = LHT_METRICS_LOAD(stat_cache_hits_total);
        ASSERT_EQ(main_cb(&p), LSI_OK);
        EXPECT_EQ(LHT_METRICS_LOAD(stat_cache_hits_total), stat_hits_before);
        htaccess_req_ctx_t *rctx = htaccess_req_ctx_get(s.handle(), 0);
        ASSERT_NE(rctx, nullptr);
        EXPECT_EQ(rctx->early_handoff_valid, 0);
    }

    /* Mismatch 3: doc_root mutated between Early and Main -> loads alt_root plan */
    {
        std::string alt_root = root_ + "/alt";
        ASSERT_EQ(mkdir(alt_root.c_str(), 0755), 0);
        ASSERT_TRUE(write_file(alt_root + "/.htaccess", "Header set X-Alt 1\n"));
        MockSession s;
        s.set_doc_root(root_);
        s.set_request_uri("/doc-change");
        s.add_env_var("HTACCESS_ALLOW_OVERRIDE", "All");
        lsi_param_t p{};
        p.session = s.handle();
        ASSERT_EQ(early_cb(&p), LSI_OK);
        s.set_doc_root(alt_root);
        ASSERT_EQ(main_cb(&p), LSI_OK);
        htaccess_req_ctx_t *rctx = htaccess_req_ctx_get(s.handle(), 0);
        ASSERT_NE(rctx, nullptr);
        ASSERT_NE(rctx->plan, nullptr);
        ASSERT_NE(rctx->plan->directives, nullptr);
        EXPECT_STREQ(rctx->plan->directives->name, "X-Alt");
    }

    /* Mismatch 4: AllowOverride mutated between Early and Main -> drops root plan */
    {
        MockSession s;
        s.set_doc_root(root_);
        s.set_request_uri("/ao-change");
        s.add_env_var("HTACCESS_ALLOW_OVERRIDE", "All");
        lsi_param_t p{};
        p.session = s.handle();
        ASSERT_EQ(early_cb(&p), LSI_OK);
        s.add_env_var("HTACCESS_ALLOW_OVERRIDE", "None");
        ASSERT_EQ(main_cb(&p), LSI_OK);
        htaccess_req_ctx_t *rctx = htaccess_req_ctx_get(s.handle(), 0);
        ASSERT_NE(rctx, nullptr);
        EXPECT_EQ(rctx->plan, nullptr);
    }

    /* Mismatch 5: target dir swapped to escaping symlink between Early and Main -> denied */
    {
        std::string outside = make_temp_dir("lht_early_swap_out");
        ASSERT_FALSE(outside.empty());
        std::string sub = root_ + "/swapdir";
        ASSERT_EQ(mkdir(sub.c_str(), 0755), 0);
        ASSERT_TRUE(write_file(sub + "/.htaccess", "Header set X-Swap ok\n"));

        MockSession s;
        s.set_doc_root(root_);
        s.set_request_uri("/swapdir/file.txt");
        lsi_param_t p{};
        p.session = s.handle();
        ASSERT_EQ(early_cb(&p), LSI_OK);
        htaccess_req_ctx_t *rctx = htaccess_req_ctx_get(s.handle(), 0);
        ASSERT_NE(rctx, nullptr);
        EXPECT_EQ(rctx->early_handoff_valid, 1);

        rm_tree(sub);
        ASSERT_EQ(symlink(outside.c_str(), sub.c_str()), 0);
        EXPECT_EQ(main_cb(&p), LSI_DENY);
        EXPECT_EQ(s.get_status_code(), 403);
        rm_tree(outside);
    }
}

/* 4. Reentrant scratch arena nesting & out-of-order release safety */
TEST_F(DirPlanTest, ReentrantScratchArenaNesting)
{
    lht_worker_scratch_t *s0 = lht_scratch_acquire();
    ASSERT_NE(s0, nullptr);
    EXPECT_EQ(s0->is_heap, 0u);
    snprintf(s0->target_dir, sizeof(s0->target_dir), "slot0");

    lht_worker_scratch_t *s1 = lht_scratch_acquire();
    ASSERT_NE(s1, nullptr);
    EXPECT_EQ(s1->is_heap, 1u);
    EXPECT_NE(s0, s1);
    snprintf(s1->target_dir, sizeof(s1->target_dir), "slot1");

    /* Release outer slot first; next acquire reuses TLS slot without aliasing s1. */
    lht_scratch_release(s0);
    lht_worker_scratch_t *s2 = lht_scratch_acquire();
    ASSERT_NE(s2, nullptr);
    EXPECT_EQ(s2->is_heap, 0u);
    EXPECT_NE(s2, s1);
    EXPECT_STREQ(s1->target_dir, "slot1");

    lht_scratch_release(s2);
    lht_scratch_release(s1);
    lht_scratch_thread_cleanup();
}

/* 5. <If> latch reset, nested containers, and >128 <If> heap overflow path */
TEST_F(DirPlanTest, IfLatchResetNestedAndHeapOverflow)
{
    std::string ht;
    for (int i = 0; i < 140; i++) {
        ht += "<If \"%{HTTP_USER_AGENT} == 'agent-" + std::to_string(i) + "'\">\n";
        ht += "    SetEnv MATCHED_" + std::to_string(i) + " 1\n";
        ht += "</If>\n";
    }
    ht += "<FilesMatch \"\\.txt$\">\n"
          "    <If \"%{HTTP_USER_AGENT} == 'nested-hit'\">\n"
          "        SetEnv NESTED_HIT 1\n"
          "    </If>\n"
          "</FilesMatch>\n";
    ASSERT_TRUE(write_file(root_ + "/.htaccess", ht));

    MockSession s;
    s.set_doc_root(root_);
    s.set_request_uri("/file.txt");

    int err = 0;
    const htaccess_dir_plan_t *plan =
        htaccess_dirwalk_plan_get(s.handle(), root_.c_str(), root_.c_str(), &err);
    ASSERT_EQ(err, 0);
    ASSERT_NE(plan, nullptr);
    EXPECT_GT(plan->if_node_count, static_cast<uint32_t>(HTACCESS_IF_LATCH_INLINE));

    htaccess_req_ctx_t *rctx = htaccess_req_ctx_get(s.handle(), 1);
    ASSERT_NE(rctx, nullptr);
    ASSERT_EQ(htaccess_req_ctx_if_latch_reset(rctx, plan), 0);
    EXPECT_NE(rctx->if_latched_heap, nullptr);

    /* Eval 1: match index 135 */
    s.add_request_header("User-Agent", "agent-135");
    ASSERT_EQ(
        eval_scope_cond_env(s.handle(), rctx, plan->directives, "/file.txt", 9, "/file.txt", 9), 0);
    EXPECT_EQ(s.get_env_var("MATCHED_135"), "1");
    EXPECT_EQ(s.get_env_var("NESTED_HIT"), "");

    /* Eval 2 on SAME plan: changing UA must reset latches cleanly. */
    s.add_request_header("User-Agent", "nested-hit");
    ASSERT_EQ(
        eval_scope_cond_env(s.handle(), rctx, plan->directives, "/file.txt", 9, "/file.txt", 9), 0);
    EXPECT_EQ(s.get_env_var("NESTED_HIT"), "1");

    /* Frozen AST req_latched MUST remain 0 on every <If> node. */
    for (const htaccess_directive_t *d = plan->directives; d; d = d->next) {
        if (d->type == DIR_IF || d->type == DIR_ELSEIF || d->type == DIR_ELSE)
            EXPECT_EQ(d->data.if_block.req_latched, 0);
    }

    /* Reset via reset_for_uri_map clears latch plan binding cleanly. */
    htaccess_req_ctx_reset_for_uri_map(rctx);
    EXPECT_EQ(rctx->if_latched_plan, nullptr);
    EXPECT_EQ(rctx->if_latched_count, 0u);
    htaccess_dir_plan_release(plan);
}

/* 6. Short-TTL positive + negative cache, expiration, policy_epoch, signed TTL=0 */
TEST_F(DirPlanTest, ShortTtlPositiveNegativeEpochAndSignedBypass)
{
    EXPECT_EQ(htaccess_stat_cache_ttl_ms(), LHT_PLAN_STAT_CACHE_DEFAULT_TTL_MS);
    {
        ScopedEnv e("HTACCESS_STAT_CACHE_TTL_MS", "999999");
        EXPECT_EQ(htaccess_stat_cache_ttl_ms(), LHT_PLAN_STAT_CACHE_MAX_TTL_MS);
    }
    {
        ScopedEnv e("HTACCESS_STAT_CACHE_TTL_MS", "badval");
        EXPECT_EQ(htaccess_stat_cache_ttl_ms(), 0);
    }

    /* Positive cache hit inside TTL=1000ms + instant policy_epoch invalidation */
    std::string pos = root_ + "/pos";
    ASSERT_EQ(mkdir(pos.c_str(), 0755), 0);
    ASSERT_TRUE(write_file(pos + "/.htaccess", "Header set X-Ver v1\n"));

    MockSession s;
    s.set_doc_root(root_);
    int err = 0;

    const htaccess_dir_plan_t *p1 =
        htaccess_dirwalk_plan_get(s.handle(), root_.c_str(), pos.c_str(), &err);
    ASSERT_EQ(err, 0);
    ASSERT_NE(p1, nullptr);
    EXPECT_EQ(p1->is_negative, 0u);

    uint64_t pos_hits_before = LHT_METRICS_LOAD(stat_cache_hits_total);
    const htaccess_dir_plan_t *p2 =
        htaccess_dirwalk_plan_get(s.handle(), root_.c_str(), pos.c_str(), &err);
    ASSERT_EQ(err, 0);
    EXPECT_EQ(p2, p1);
    EXPECT_EQ(LHT_METRICS_LOAD(stat_cache_hits_total), pos_hits_before + 1u);
    htaccess_dir_plan_release(p2);

    /* Modify file within same TTL window: still cached until policy_epoch bump. */
    ASSERT_TRUE(write_file(pos + "/.htaccess", "Header set X-Ver v2-longer\n"));
    const htaccess_dir_plan_t *p_cached =
        htaccess_dirwalk_plan_get(s.handle(), root_.c_str(), pos.c_str(), &err);
    ASSERT_EQ(err, 0);
    ASSERT_NE(p_cached->directives, nullptr);
    EXPECT_STREQ(p_cached->directives->value, "v1");
    htaccess_dir_plan_release(p_cached);

    (void)lht_metrics_policy_epoch_bump();
    const htaccess_dir_plan_t *p_fresh =
        htaccess_dirwalk_plan_get(s.handle(), root_.c_str(), pos.c_str(), &err);
    ASSERT_EQ(err, 0);
    ASSERT_NE(p_fresh->directives, nullptr);
    EXPECT_STREQ(p_fresh->directives->value, "v2-longer");
    htaccess_dir_plan_release(p_fresh);
    htaccess_dir_plan_release(p1);

    /* TTL expiration revalidates file metadata */
    {
        ScopedEnv short_ttl("HTACCESS_STAT_CACHE_TTL_MS", "80");
        ASSERT_TRUE(write_file(pos + "/.htaccess", "Header set X-Ver v3-expired-longer\n"));
        const htaccess_dir_plan_t *p_old =
            htaccess_dirwalk_plan_get(s.handle(), root_.c_str(), pos.c_str(), &err);
        ASSERT_EQ(err, 0);
        ASSERT_NE(p_old->directives, nullptr);
        ASSERT_TRUE(write_file(pos + "/.htaccess", "Header set X-Ver v4-after-ttl-expiry\n"));
        std::this_thread::sleep_for(std::chrono::milliseconds(110));
        const htaccess_dir_plan_t *p_exp =
            htaccess_dirwalk_plan_get(s.handle(), root_.c_str(), pos.c_str(), &err);
        ASSERT_EQ(err, 0);
        ASSERT_NE(p_exp->directives, nullptr);
        EXPECT_STREQ(p_exp->directives->value, "v4-after-ttl-expiry");
        htaccess_dir_plan_release(p_exp);
        htaccess_dir_plan_release(p_old);
    }

    /* Negative cache hit (all-ENOENT) */
    std::string neg = root_ + "/neg";
    ASSERT_EQ(mkdir(neg.c_str(), 0755), 0);
    const htaccess_dir_plan_t *n1 =
        htaccess_dirwalk_plan_get(s.handle(), root_.c_str(), neg.c_str(), &err);
    ASSERT_EQ(err, 0);
    ASSERT_NE(n1, nullptr);
    EXPECT_EQ(n1->is_negative, 1u);

    uint64_t neg_hits_before = LHT_METRICS_LOAD(stat_cache_neg_hits_total);
    const htaccess_dir_plan_t *n2 =
        htaccess_dirwalk_plan_get(s.handle(), root_.c_str(), neg.c_str(), &err);
    ASSERT_EQ(err, 0);
    EXPECT_EQ(n2, n1);
    EXPECT_EQ(LHT_METRICS_LOAD(stat_cache_neg_hits_total), neg_hits_before + 1u);
    htaccess_dir_plan_release(n2);
    htaccess_dir_plan_release(n1);

    /* ENOTDIR (regular file where directory expected) MUST NOT set is_negative = 1. */
    std::string reg = root_ + "/not_a_dir";
    ASSERT_TRUE(write_file(reg, "plain"));
    std::string child_under_reg = reg + "/sub";
    const htaccess_dir_plan_t *nd =
        htaccess_dirwalk_plan_get(s.handle(), root_.c_str(), child_under_reg.c_str(), &err);
    if (nd) {
        EXPECT_EQ(nd->is_negative, 0u);
        htaccess_dir_plan_release(nd);
    }

    /* Live PolicySignMode != off forces effective TTL = 0 (no bypass on negative dirs). */
    {
        ScopedEnv sm("LITEHTTPD_POLICY_SIGNING", "enforce-root");
        int s_err = 0;
        const htaccess_dir_plan_t *sp =
            htaccess_dirwalk_plan_get(s.handle(), root_.c_str(), neg.c_str(), &s_err);
        EXPECT_NE(s_err, 0);
        EXPECT_EQ(sp, nullptr);
    }
}

/* 7. Symlink swap outside doc_root blocked immediately + request_path_uses_symlink fail-closed */
TEST_F(DirPlanTest, SymlinkSwapBlockedImmediatelyAndFailClosed)
{
    std::string outside = make_temp_dir("lht_outside");
    ASSERT_FALSE(outside.empty());
    std::string sub = root_ + "/sub";
    ASSERT_EQ(mkdir(sub.c_str(), 0755), 0);
    ASSERT_TRUE(write_file(sub + "/index.html", "safe"));

    lht_worker_scratch_t *sc = lht_scratch_acquire();
    ASSERT_NE(sc, nullptr);
    int len1 =
        build_target_dir_buf(root_.c_str(), static_cast<int>(root_.size()), "/sub/index.html", 15,
                             sc->target_dir, sizeof(sc->target_dir), sc);
    EXPECT_GT(len1, 0);

    /* Swap sub directory to a symlink pointing outside doc_root with TTL=1000ms active. */
    rm_tree(sub);
    ASSERT_EQ(symlink(outside.c_str(), sub.c_str()), 0);

    int len2 =
        build_target_dir_buf(root_.c_str(), static_cast<int>(root_.size()), "/sub/index.html", 15,
                             sc->target_dir, sizeof(sc->target_dir), sc);
    EXPECT_LT(len2, 0);
    lht_scratch_release(sc);

    /* request_path_uses_symlink must fail closed (return 1) on EACCES (skip if root). */
    if (geteuid() != 0) {
        std::string locked = root_ + "/locked";
        ASSERT_EQ(mkdir(locked.c_str(), 0755), 0);
        ASSERT_EQ(chmod(locked.c_str(), 0000), 0);
        int sym_rc = request_path_uses_symlink(root_.c_str(), static_cast<int>(root_.size()),
                                               "/locked/secret.txt", 18);
        EXPECT_EQ(sym_rc, 1);
        ASSERT_EQ(chmod(locked.c_str(), 0755), 0);
    }

    rm_tree(outside);
}

/* 8. Exhaustive 132/132 feature_mask coverage & recursive container bits */
TEST_F(DirPlanTest, FeatureMaskExhaustiveAndRecursiveContainers)
{
    for (int i = 0; i < LHT_DIR_COUNT; i++) {
        EXPECT_NE(htaccess_directive_feature_bit(static_cast<directive_type_t>(i)), 0ULL)
            << "DIR_* index " << i << " missing feature_mask bit";
    }
    EXPECT_EQ(htaccess_directive_feature_bit(DIR_AI_POLICY_VERIFY),
              LHT_FEAT_AI_POLICY | LHT_FEAT_VERIFIED_BOT);

    ASSERT_TRUE(write_file(root_ + "/.htaccess", "<If \"%{REQUEST_METHOD} == 'GET'\">\n"
                                                 "    <FilesMatch \"\\.html$\">\n"
                                                 "        <Limit GET>\n"
                                                 "            Header set X-Nested 1\n"
                                                 "        </Limit>\n"
                                                 "    </FilesMatch>\n"
                                                 "    ErrorDocument 404 /custom404.html\n"
                                                 "</If>\n"));
    MockSession s;
    s.set_doc_root(root_);
    int err = 0;
    const htaccess_dir_plan_t *p =
        htaccess_dirwalk_plan_get(s.handle(), root_.c_str(), root_.c_str(), &err);
    ASSERT_EQ(err, 0);
    ASSERT_NE(p, nullptr);
    EXPECT_TRUE(p->feature_mask & LHT_FEAT_IF);
    EXPECT_TRUE(p->feature_mask & LHT_FEAT_FILES_MATCH);
    EXPECT_TRUE(p->feature_mask & LHT_FEAT_LIMIT);
    EXPECT_TRUE(p->feature_mask & LHT_FEAT_HEADER);
    EXPECT_TRUE(p->feature_mask & LHT_FEAT_ERROR_DOC);
    EXPECT_FALSE(p->feature_mask & LHT_FEAT_REWRITE);
    EXPECT_GE(htaccess_dir_plan_regex_count_for_test(p), 1); /* <FilesMatch> precompiled */
    htaccess_dir_plan_release(p);
}

/* 9. CL9 policy_epoch monotonicity helper check */
TEST_F(DirPlanTest, MetricsCl9PolicyEpochAtomicity)
{
    uint64_t e0 = lht_metrics_policy_epoch_load();
    uint64_t e1 = lht_metrics_policy_epoch_bump();
    EXPECT_EQ(e1, e0 + 1u);
    EXPECT_EQ(lht_metrics_policy_epoch_load(), e0 + 1u);
}

/* 10. Path traversal denial log on org_uri must not UAF (verified under ASan) */
TEST_F(DirPlanTest, PathTraversalDenialLogOrgUriNoUaf)
{
    lsi_callback_pf main_cb = find_uri_map_cb(false);
    ASSERT_NE(main_cb, nullptr);

    MockSession s;
    s.set_doc_root(root_);
    s.set_request_uri("/safe");
    lht_test_set_fake_org_uri("/a/../secret");
    lsi_param_t p{};
    p.session = s.handle();
    int rc = main_cb(&p);
    lht_test_set_fake_org_uri(nullptr);

    EXPECT_EQ(rc, LSI_DENY);
    EXPECT_EQ(s.get_status_code(), 403);
}

/* 11. Request-phase <If> latch retained safely and preserved into response phase */
TEST_F(DirPlanTest, IfLatchRetainedAndPreservedIntoResponsePhase)
{
    ASSERT_TRUE(write_file(root_ + "/.htaccess", "<If \"%{ENV:LATCH_FLAG} != 'set'\">\n"
                                                 "    SetEnv LATCH_FLAG set\n"
                                                 "    Header set X-If-Branch matched\n"
                                                 "</If>\n"
                                                 "<Else>\n"
                                                 "    Header set X-If-Branch else\n"
                                                 "</Else>\n"));
    lsi_callback_pf main_cb = find_uri_map_cb(false);
    lsi_callback_pf send_cb = find_send_resp_cb();
    ASSERT_NE(main_cb, nullptr);
    ASSERT_NE(send_cb, nullptr);

    MockSession s;
    s.set_doc_root(root_);
    s.set_request_uri("/index.html");
    lsi_param_t p{};
    p.session = s.handle();

    ASSERT_EQ(main_cb(&p), LSI_OK);
    EXPECT_EQ(s.get_env_var("LATCH_FLAG"), "set");

    htaccess_req_ctx_t *rctx = htaccess_req_ctx_get(s.handle(), 0);
    ASSERT_NE(rctx, nullptr);
    ASSERT_NE(rctx->plan, nullptr);
    EXPECT_EQ(rctx->if_latched_plan, rctx->plan);
    /* cache + rctx->plan + rctx->if_latched_plan */
    EXPECT_EQ(htaccess_dir_plan_refcount_for_test(rctx->plan), 3u);

    /* Evicting from cache while only if_latched_plan remains must keep memory valid. */
    const htaccess_dir_plan_t *pinned = rctx->plan;
    htaccess_dir_plan_retain(pinned);
    htaccess_dir_plan_cache_clear();
    EXPECT_EQ(htaccess_dir_plan_refcount_for_test(pinned), 3u);

    ASSERT_EQ(send_cb(&p), LSI_OK);
    EXPECT_EQ(s.get_response_header("X-If-Branch"), "matched");
    EXPECT_EQ(rctx->plan, nullptr);
    EXPECT_EQ(rctx->if_latched_plan, nullptr);
    EXPECT_EQ(htaccess_dir_plan_refcount_for_test(pinned), 1u);

    /* When a frozen plan is attached without if_latched_plan, never fall back to AST latch. */
    htaccess_req_ctx_set_plan(rctx, pinned);
    EXPECT_EQ(rctx->if_latched_plan, nullptr);
    EXPECT_EQ(htaccess_req_ctx_if_latch_get(rctx, pinned->directives), -2);
    EXPECT_EQ(htaccess_req_ctx_if_latch_set(rctx, pinned->directives, 1), -1);
    const htaccess_directive_t *after = nullptr;
    int if_err = 0;
    EXPECT_EQ(select_req_if_branch(s.handle(), pinned->directives, &after, &if_err), nullptr);
    EXPECT_EQ(if_err, 1);
    const char *standalone_src = "<If \"1 == 1\">\n    SetEnv X 1\n</If>\n";
    htaccess_directive_t *standalone = htaccess_parse(standalone_src, strlen(standalone_src), "t");
    ASSERT_NE(standalone, nullptr);
    EXPECT_EQ(
        eval_scope_cond_env(s.handle(), rctx, standalone, "/index.html", 11, "/index.html", 11),
        -1);
    EXPECT_EQ(standalone->data.if_block.req_latched, 0);
    htaccess_directives_free(standalone);
    EXPECT_EQ(pinned->directives->data.if_block.req_latched, 0);
    htaccess_req_ctx_set_plan(rctx, nullptr);
    htaccess_dir_plan_release(pinned);
}

/* 12. Symlinked docRoot enforces .htaccess; invalid_dir fails closed */
TEST_F(DirPlanTest, SymlinkedDocRootEnforcedAndInvalidDirFailsClosed)
{
    std::string real_root = root_ + "/real_site";
    std::string sym_root = root_ + "/sym_site";
    ASSERT_EQ(mkdir(real_root.c_str(), 0755), 0);
    ASSERT_TRUE(write_file(real_root + "/.htaccess", "Header set X-SymDocRoot enforced\n"));
    ASSERT_EQ(symlink(real_root.c_str(), sym_root.c_str()), 0);

    lsi_callback_pf early_cb = find_uri_map_cb(true);
    lsi_callback_pf main_cb = find_uri_map_cb(false);
    lsi_callback_pf send_cb = find_send_resp_cb();
    ASSERT_NE(early_cb, nullptr);
    ASSERT_NE(main_cb, nullptr);
    ASSERT_NE(send_cb, nullptr);

    MockSession s;
    s.set_doc_root(sym_root);
    s.set_request_uri("/page.html");
    lsi_param_t p{};
    p.session = s.handle();
    ASSERT_EQ(early_cb(&p), LSI_OK);
    ASSERT_EQ(main_cb(&p), LSI_OK);
    ASSERT_EQ(send_cb(&p), LSI_OK);
    EXPECT_EQ(s.get_response_header("X-SymDocRoot"), "enforced");

    /* Target outside walk_root must fail closed (err_out == 1). */
    int err = 0;
    const htaccess_dir_plan_t *bad =
        htaccess_dirwalk_plan_get(s.handle(), root_.c_str(), "/completely/outside", &err);
    EXPECT_EQ(err, 1);
    EXPECT_EQ(bad, nullptr);
}

/* 13. 0711 execute-only docroot still catches symlink escape; 0000 fails closed */
TEST_F(DirPlanTest, ExecuteOnly0711DocRootCatchesSymlinkEscape)
{
    if (geteuid() == 0)
        GTEST_SKIP() << "root bypasses 0711/0000 DAC checks";

    std::string outside = make_temp_dir("lht_0711_out");
    std::string dr0711 = root_ + "/dr0711";
    std::string sub = dr0711 + "/sub";
    ASSERT_FALSE(outside.empty());
    ASSERT_EQ(mkdir(dr0711.c_str(), 0755), 0);
    ASSERT_EQ(mkdir(sub.c_str(), 0755), 0);
    ASSERT_TRUE(write_file(sub + "/index.html", "ok"));
    ASSERT_EQ(symlink(outside.c_str(), (dr0711 + "/escape").c_str()), 0);
    ASSERT_EQ(chmod(dr0711.c_str(), 0711), 0);

    lht_worker_scratch_t *sc = lht_scratch_acquire();
    ASSERT_NE(sc, nullptr);
    EXPECT_GT(build_target_dir_buf(dr0711.c_str(), static_cast<int>(dr0711.size()),
                                   "/sub/index.html", 15, sc->target_dir, sizeof(sc->target_dir),
                                   sc),
              0);
    EXPECT_LT(build_target_dir_buf(dr0711.c_str(), static_cast<int>(dr0711.size()),
                                   "/escape/secret.txt", 18, sc->target_dir, sizeof(sc->target_dir),
                                   sc),
              0);
    ASSERT_EQ(chmod(dr0711.c_str(), 0755), 0);

    lht_scratch_release(sc);
    rm_tree(outside);
}

/* 14. MAX_DIR_DEPTH=128, depth overflow and '..' fail closed without negative caching */
TEST_F(DirPlanTest, DepthLimit128AndDotDotFailClosed)
{
    std::string ok127 = root_;
    for (int i = 0; i < 127; i++)
        ok127 += "/a";
    std::string deep128 = ok127 + "/a";

    MockSession s;
    s.set_doc_root(root_);
    int err = 0;
    const htaccess_dir_plan_t *p_ok =
        htaccess_dirwalk_plan_get(s.handle(), root_.c_str(), ok127.c_str(), &err);
    EXPECT_EQ(err, 0);
    ASSERT_NE(p_ok, nullptr);
    htaccess_dir_plan_release(p_ok);

    size_t count_before = htaccess_dir_plan_cache_count();
    err = 0;
    const htaccess_dir_plan_t *p_deep =
        htaccess_dirwalk_plan_get(s.handle(), root_.c_str(), deep128.c_str(), &err);
    EXPECT_EQ(err, 1);
    EXPECT_EQ(p_deep, nullptr);
    EXPECT_EQ(htaccess_dir_plan_cache_count(), count_before);

    std::string dotdot = root_ + "/a/../b";
    err = 0;
    htaccess_directive_t *dd = htaccess_dirwalk_ex(s.handle(), root_.c_str(), dotdot.c_str(), &err);
    EXPECT_EQ(err, 1);
    EXPECT_EQ(dd, nullptr);
}

/* 15. doc_root isolates dir_plan_t cache entries sharing HTACCESS_VHROOT */
TEST_F(DirPlanTest, DocRootIncludedInPlanCacheKey)
{
    std::string site1 = root_ + "/site1";
    std::string sub = site1 + "/sub";
    ASSERT_EQ(mkdir(site1.c_str(), 0755), 0);
    ASSERT_EQ(mkdir(sub.c_str(), 0755), 0);
    ASSERT_TRUE(write_file(sub + "/.htaccess", "RewriteRule ^foo$ bar [L]\n"));

    ScopedEnv vh("HTACCESS_VHROOT", root_.c_str());
    MockSession s;
    s.add_env_var("HTACCESS_VHOST_ID", "shared-vh");

    int err = 0;
    const htaccess_dir_plan_t *p1 =
        htaccess_dirwalk_plan_get(s.handle(), site1.c_str(), sub.c_str(), &err);
    ASSERT_EQ(err, 0);
    ASSERT_NE(p1, nullptr);

    const htaccess_dir_plan_t *p2 =
        htaccess_dirwalk_plan_get(s.handle(), root_.c_str(), sub.c_str(), &err);
    ASSERT_EQ(err, 0);
    ASSERT_NE(p2, nullptr);

    EXPECT_NE(p1, p2);
    EXPECT_NE(p1->ctx_hash, p2->ctx_hash);
    EXPECT_STREQ(p1->doc_root, site1.c_str());
    EXPECT_STREQ(p2->doc_root, root_.c_str());
    ASSERT_NE(p1->directives, nullptr);
    ASSERT_NE(p2->directives, nullptr);
    EXPECT_STREQ(p1->directives->data.rewrite_rule.perdir_prefix, "/sub/");
    EXPECT_STREQ(p2->directives->data.rewrite_rule.perdir_prefix, "/site1/sub/");

    htaccess_dir_plan_release(p2);
    htaccess_dir_plan_release(p1);
}

/* 16. Intermediate directory replaced with symlink invalidates cached plan */
TEST_F(DirPlanTest, IntermediateDirSymlinkSwapInvalidatesPlan)
{
    ScopedEnv ttl0("HTACCESS_STAT_CACHE_TTL_MS", "0");
    std::string mid = root_ + "/mid";
    std::string alt_mid = root_ + "/alt_mid";
    ASSERT_EQ(mkdir(mid.c_str(), 0755), 0);
    ASSERT_EQ(mkdir(alt_mid.c_str(), 0755), 0);
    ASSERT_TRUE(write_file(mid + "/.htaccess", "Header set X-Mid orig\n"));
    ASSERT_TRUE(write_file(alt_mid + "/.htaccess", "Header set X-Mid swapped\n"));

    MockSession s;
    s.set_doc_root(root_);
    int err = 0;
    const htaccess_dir_plan_t *p1 =
        htaccess_dirwalk_plan_get(s.handle(), root_.c_str(), mid.c_str(), &err);
    ASSERT_EQ(err, 0);
    ASSERT_NE(p1, nullptr);
    EXPECT_STREQ(p1->directives->value, "orig");

    rm_tree(mid);
    ASSERT_EQ(symlink(alt_mid.c_str(), mid.c_str()), 0);

    const htaccess_dir_plan_t *p2 =
        htaccess_dirwalk_plan_get(s.handle(), root_.c_str(), mid.c_str(), &err);
    ASSERT_EQ(err, 0);
    ASSERT_NE(p2, nullptr);
    EXPECT_NE(p2, p1);
    EXPECT_STREQ(p2->directives->value, "swapped");

    htaccess_dir_plan_release(p2);
    htaccess_dir_plan_release(p1);
}

/* 17. Sidecar collects regexes inside <Require*> containers & accounts expr bytes */
TEST_F(DirPlanTest, SidecarCollectsRequireContainerRegexAndAccountsExprBytes)
{
    std::string short_dir = root_ + "/expr_short";
    std::string long_dir = root_ + "/expr_long";
    ASSERT_EQ(mkdir(short_dir.c_str(), 0755), 0);
    ASSERT_EQ(mkdir(long_dir.c_str(), 0755), 0);
    ASSERT_TRUE(write_file(short_dir + "/.htaccess",
                           "<RequireAny>\n"
                           "    Require expr \"%{REQUEST_URI} =~ /secret-[0-9]+/\"\n"
                           "</RequireAny>\n"));
    std::string long_pat(200, 'x');
    ASSERT_TRUE(write_file(long_dir + "/.htaccess", "<RequireAny>\n"
                                                    "    Require expr \"%{REQUEST_URI} =~ /" +
                                                        long_pat +
                                                        "/\"\n"
                                                        "</RequireAny>\n"));

    MockSession s;
    s.set_doc_root(root_);
    int err = 0;
    const htaccess_dir_plan_t *p_short =
        htaccess_dirwalk_plan_get(s.handle(), root_.c_str(), short_dir.c_str(), &err);
    ASSERT_EQ(err, 0);
    ASSERT_NE(p_short, nullptr);
    EXPECT_GE(htaccess_dir_plan_regex_count_for_test(p_short), 1);

    const htaccess_dir_plan_t *p_long =
        htaccess_dirwalk_plan_get(s.handle(), root_.c_str(), long_dir.c_str(), &err);
    ASSERT_EQ(err, 0);
    ASSERT_NE(p_long, nullptr);
    EXPECT_GE(htaccess_dir_plan_regex_count_for_test(p_long), 1);
    EXPECT_GT(p_long->mem_bytes, p_short->mem_bytes + 150u);

    htaccess_dir_plan_release(p_long);
    htaccess_dir_plan_release(p_short);
}

/* 18. Cached doc_root/fd invalidates on symlink swap & cleans up cleanly */
TEST_F(DirPlanTest, CachedDocRootSwapAndBuildTargetDirBufEx)
{
    std::string real_a = root_ + "/real_a";
    std::string real_b = root_ + "/real_b";
    std::string link_root = root_ + "/doc_link";
    ASSERT_EQ(mkdir(real_a.c_str(), 0755), 0);
    ASSERT_EQ(mkdir((real_a + "/app").c_str(), 0755), 0);
    ASSERT_EQ(mkdir((real_a + "/app/v1").c_str(), 0755), 0);
    ASSERT_TRUE(write_file(real_a + "/app/v1/page.html", "ok"));
    ASSERT_EQ(mkdir(real_b.c_str(), 0755), 0);
    ASSERT_EQ(symlink(real_a.c_str(), link_root.c_str()), 0);

    char res_buf[PATH_MAX];
    ASSERT_EQ(lht_resolve_cached_doc_root(link_root.c_str(), static_cast<int>(link_root.size()),
                                          res_buf, sizeof(res_buf)),
              1);
    EXPECT_STREQ(res_buf, real_a.c_str());

    /* Fast path: regular leaf file under real subdirs yields verified_no_symlinks=1, is_dir=0,
     * and exact target-dir (dev, ino) without redundant lstat(). */
    lht_worker_scratch_t *sc = lht_scratch_acquire();
    ASSERT_NE(sc, nullptr);
    lht_tdir_info_t info{};
    int n = build_target_dir_buf_ex(link_root.c_str(), static_cast<int>(link_root.size()),
                                    "/app/v1/page.html", 17, sc->target_dir, sizeof(sc->target_dir),
                                    sc, &info, 1);
    ASSERT_GT(n, 0);
    EXPECT_STREQ(sc->target_dir, (real_a + "/app/v1").c_str());
    EXPECT_EQ(info.verified_no_symlinks, 1);
    EXPECT_EQ(info.is_dir, 0);
    EXPECT_EQ(info.has_tdir_st, 1);
    struct stat expected_st{};
    ASSERT_EQ(lstat((real_a + "/app/v1").c_str(), &expected_st), 0);
    EXPECT_EQ(info.tdir_st.st_dev, expected_st.st_dev);
    EXPECT_EQ(info.tdir_st.st_ino, expected_st.st_ino);

    /* Symlinked intermediate dir drops verified_no_symlinks & is_dir back to safe defaults. */
    std::string sym_dir = real_a + "/app/sym";
    ASSERT_EQ(symlink((real_a + "/app/v1").c_str(), sym_dir.c_str()), 0);
    n = build_target_dir_buf_ex(link_root.c_str(), static_cast<int>(link_root.size()),
                                "/app/sym/page.html", 18, sc->target_dir, sizeof(sc->target_dir),
                                sc, &info, 1);
    ASSERT_GT(n, 0);
    EXPECT_EQ(info.verified_no_symlinks, 0);
    EXPECT_EQ(info.is_dir, -1);
    EXPECT_EQ(info.has_tdir_st, 0);

    /* Atomic symlink swap of doc_root invalidates cached resolved path immediately. */
    std::string tmp_link = root_ + "/doc_link.tmp";
    ASSERT_EQ(symlink(real_b.c_str(), tmp_link.c_str()), 0);
    ASSERT_EQ(rename(tmp_link.c_str(), link_root.c_str()), 0);
    ASSERT_EQ(lht_resolve_cached_doc_root(link_root.c_str(), static_cast<int>(link_root.size()),
                                          res_buf, sizeof(res_buf)),
              1);
    EXPECT_STREQ(res_buf, real_b.c_str());

    lht_scratch_release(sc);
    lht_target_dir_cache_cleanup();
}

/* 19. Negative plan retained on rctx->plan across hooks, upstream vetoes still enforced */
TEST_F(DirPlanTest, NegativePlanFastPathKeepsUpstreamVetoesAndReleasesPlan)
{
    std::string v1 = root_ + "/app/v1";
    ASSERT_EQ(mkdir((root_ + "/app").c_str(), 0755), 0);
    ASSERT_EQ(mkdir(v1.c_str(), 0755), 0);
    ASSERT_TRUE(write_file(v1 + "/page.html", "hello"));

    lsi_callback_pf early_cb = find_uri_map_cb(true);
    lsi_callback_pf main_cb = find_uri_map_cb(false);
    lsi_callback_pf rcvd_cb = find_rcvd_resp_cb();
    lsi_callback_pf send_cb = find_send_resp_cb();
    ASSERT_NE(early_cb, nullptr);
    ASSERT_NE(main_cb, nullptr);
    ASSERT_NE(rcvd_cb, nullptr);
    ASSERT_NE(send_cb, nullptr);

    /* Clean request: negative plan retained after URI_MAP, cleared by SEND_RESP_HEADER. */
    {
        MockSession s;
        s.set_doc_root(root_);
        s.set_request_uri("/app/v1/page.html");
        lsi_param_t p{};
        p.session = s.handle();

        ASSERT_EQ(early_cb(&p), LSI_OK);
        ASSERT_EQ(main_cb(&p), LSI_OK);
        htaccess_req_ctx_t *rctx = htaccess_req_ctx_get(s.handle(), 0);
        ASSERT_NE(rctx, nullptr);
        ASSERT_NE(rctx->plan, nullptr);
        EXPECT_EQ(rctx->plan->is_negative, 1u);
        EXPECT_EQ(rctx->plan->feature_mask, 0ULL);

        ASSERT_EQ(rcvd_cb(&p), LSI_OK);
        EXPECT_TRUE(s.get_response_header("X-LiteSpeed-Cache-Control").empty());
        ASSERT_EQ(send_cb(&p), LSI_OK);
        EXPECT_EQ(rctx->plan, nullptr);
    }

    /* Upstream esi=on & private headers are still enforced when negative plan is active. */
    {
        MockSession s;
        s.set_doc_root(root_);
        s.set_request_uri("/app/v1/page.html");
        s.add_response_header("X-LiteSpeed-Cache-Control", "public, esi=on");
        lsi_param_t p{};
        p.session = s.handle();

        ASSERT_EQ(early_cb(&p), LSI_OK);
        ASSERT_EQ(main_cb(&p), LSI_OK);
        ASSERT_EQ(rcvd_cb(&p), LSI_OK);
        EXPECT_EQ(s.get_response_header("X-LiteSpeed-Cache-Control"), "no-cache");
        ASSERT_EQ(send_cb(&p), LSI_OK);
    }

    /* Upstream malformed X-LiteSpeed-Cache-Control quote still fails closed to no-cache. */
    {
        MockSession s;
        s.set_doc_root(root_);
        s.set_request_uri("/app/v1/page.html");
        s.add_response_header("X-LiteSpeed-Cache-Control", "public, vary=\"unclosed");
        lsi_param_t p{};
        p.session = s.handle();

        ASSERT_EQ(early_cb(&p), LSI_OK);
        ASSERT_EQ(main_cb(&p), LSI_OK);
        ASSERT_EQ(rcvd_cb(&p), LSI_OK);
        EXPECT_EQ(s.get_response_header("X-LiteSpeed-Cache-Control"), "no-cache");
        ASSERT_EQ(send_cb(&p), LSI_OK);
    }

    /* Upstream Cache-Control: private still sets no-cache on negative plan. */
    {
        MockSession s;
        s.set_doc_root(root_);
        s.set_request_uri("/app/v1/page.html");
        s.add_response_header("Cache-Control", "private, max-age=60");
        lsi_param_t p{};
        p.session = s.handle();

        ASSERT_EQ(early_cb(&p), LSI_OK);
        ASSERT_EQ(main_cb(&p), LSI_OK);
        ASSERT_EQ(rcvd_cb(&p), LSI_OK);
        EXPECT_EQ(s.get_response_header("X-LiteSpeed-Cache-Control"), "no-cache");
        ASSERT_EQ(send_cb(&p), LSI_OK);
    }
}

/* 20. HTACCESS_VHROOT ancestor swap still invalidates plan even with verified_no_symlinks=1 */
TEST_F(DirPlanTest, VhrootAncestorStillValidatedUnderTtlZero)
{
    ScopedEnv ttl0("HTACCESS_STAT_CACHE_TTL_MS", "0");
    std::string vh = root_ + "/vh";
    std::string dr = vh + "/public";
    ASSERT_EQ(mkdir(vh.c_str(), 0755), 0);
    ASSERT_EQ(mkdir(dr.c_str(), 0755), 0);
    ASSERT_TRUE(write_file(vh + "/.htaccess", "Header set X-VH v1\n"));
    ScopedEnv vh_env("HTACCESS_VHROOT", vh.c_str());

    MockSession s;
    s.set_doc_root(dr);
    int err = 0;
    const htaccess_dir_plan_t *p1 =
        htaccess_dirwalk_plan_get_ex(s.handle(), dr.c_str(), dr.c_str(), dr.c_str(), 1, &err);
    ASSERT_EQ(err, 0);
    ASSERT_NE(p1, nullptr);
    ASSERT_NE(p1->directives, nullptr);
    EXPECT_STREQ(p1->directives->value, "v1");

    ASSERT_TRUE(write_file(vh + "/.htaccess", "Header set X-VH v2-updated\n"));
    const htaccess_dir_plan_t *p2 =
        htaccess_dirwalk_plan_get_ex(s.handle(), dr.c_str(), dr.c_str(), dr.c_str(), 1, &err);
    ASSERT_EQ(err, 0);
    ASSERT_NE(p2, nullptr);
    ASSERT_NE(p2->directives, nullptr);
    EXPECT_STREQ(p2->directives->value, "v2-updated");

    htaccess_dir_plan_release(p2);
    htaccess_dir_plan_release(p1);
}

} // namespace
