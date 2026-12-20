/**
 * test_metrics.cpp — Unit & fork() integration tests for Master-mmap 0640
 * lock-free shared-memory security metrics (include/htaccess_metrics.h).
 */
#include <gtest/gtest.h>

#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <string>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

extern "C" {
#include "htaccess_metrics.h"
}

namespace {

std::string make_temp_dir()
{
    char tmpl[] = "/tmp/lht_metrics_test_XXXXXX";
    char *dir = mkdtemp(tmpl);
    return dir ? std::string(dir) : std::string();
}

void remove_dir_recursive(const std::string &dir)
{
    if (dir.empty() || dir.rfind("/tmp/lht_metrics_test_", 0) != 0)
        return;
    DIR *dp = opendir(dir.c_str());
    if (!dp)
        return;
    struct dirent *ent = nullptr;
    while ((ent = readdir(dp)) != nullptr) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0)
            continue;
        std::string p = dir + "/" + ent->d_name;
        unlink(p.c_str());
    }
    closedir(dp);
    rmdir(dir.c_str());
}

bool has_open_fd_for_path(const std::string &target_path)
{
    DIR *dp = opendir("/proc/self/fd");
    if (!dp)
        return false;
    bool found = false;
    struct dirent *ent = nullptr;
    char linkbuf[512];
    while ((ent = readdir(dp)) != nullptr) {
        if (ent->d_name[0] == '.')
            continue;
        std::string fdpath = std::string("/proc/self/fd/") + ent->d_name;
        ssize_t n = readlink(fdpath.c_str(), linkbuf, sizeof(linkbuf) - 1);
        if (n > 0) {
            linkbuf[n] = '\0';
            if (target_path == linkbuf) {
                found = true;
                break;
            }
        }
    }
    closedir(dp);
    return found;
}

class MetricsTest : public ::testing::Test {
  protected:
    void SetUp() override
    {
        dir_ = make_temp_dir();
        ASSERT_FALSE(dir_.empty());
        unsetenv("LITEHTTPD_METRICS_PATH");
        lht_metrics_reset_for_test();
    }

    void TearDown() override
    {
        lht_metrics_reset_for_test();
        unsetenv("LITEHTTPD_METRICS_PATH");
        remove_dir_recursive(dir_);
    }

    std::string dir_;
};

TEST_F(MetricsTest, AbiLayoutAndCachelineAlignment)
{
    static_assert(sizeof(lht_metrics_shm_t) == 4096, "metrics SHM page must be 4096 bytes");
    static_assert(alignof(lht_metrics_shm_t) == 64, "metrics SHM page must be 64-byte aligned");
    static_assert(offsetof(lht_metrics_shm_t, magic) % 64 == 0, "cl0");
    static_assert(offsetof(lht_metrics_shm_t, feature_flags) == 24, "feature_flags");
    static_assert(offsetof(lht_metrics_shm_t, requests_total) % 64 == 0, "cl1");
    static_assert(offsetof(lht_metrics_shm_t, bc_triggered_total) % 64 == 0, "cl2");
    static_assert(offsetof(lht_metrics_shm_t, pow_issued_total) % 64 == 0, "cl3");
    static_assert(offsetof(lht_metrics_shm_t, ratelimit_allowed_total) % 64 == 0, "cl4");
    static_assert(offsetof(lht_metrics_shm_t, auth_passed_total) % 64 == 0, "cl5");
    static_assert(offsetof(lht_metrics_shm_t, auth_cache_hits_total) == 384, "cl6");
    static_assert(offsetof(lht_metrics_shm_t, policy_sig_verified_total) == 448, "cl7");
    static_assert(offsetof(lht_metrics_shm_t, ai_policy_challenged_total) == 504, "cl7_end");
    static_assert(offsetof(lht_metrics_shm_t, verified_bot_rfc9421_total) == 512, "cl8");
    static_assert(offsetof(lht_metrics_shm_t, bot_score_high_total) == 552, "cl8_end");
    static_assert(offsetof(lht_metrics_shm_t, policy_epoch) == 576, "cl9_policy_epoch");
    static_assert(offsetof(lht_metrics_shm_t, dir_plan_hits_total) == 584, "cl9_dir_plan_hits");
    static_assert(offsetof(lht_metrics_shm_t, stat_cache_hits_total) == 592, "cl9_stat_hits");
    static_assert(offsetof(lht_metrics_shm_t, stat_cache_neg_hits_total) == 600, "cl9_neg_hits");
    static_assert(offsetof(lht_metrics_shm_t, edge_auth_pass) == 640, "edge_auth_pass");
    static_assert(offsetof(lht_metrics_shm_t, edge_auth_deny) == 648, "edge_auth_deny");
    static_assert(offsetof(lht_metrics_shm_t, edge_auth_ratelimit) == 656, "edge_auth_ratelimit");
    static_assert(offsetof(lht_metrics_shm_t, _reserved) == 704, "tail");
    EXPECT_EQ(sizeof(lht_metrics_shm_t), 4096u);
}

TEST_F(MetricsTest, MasterMmapClosesFdAndSharesAtomicIncrementsAcrossFork)
{
    std::string path = dir_ + "/metrics.shm";
    ASSERT_EQ(setenv("LITEHTTPD_METRICS_PATH", path.c_str(), 1), 0);

    ASSERT_EQ(lht_metrics_init_master(), 0);
    ASSERT_EQ(lht_metrics_is_shared(), 1);

    /* Verify file size, permissions (no group/other write bits!), and closed fd. */
    struct stat st = {};
    ASSERT_EQ(stat(path.c_str(), &st), 0);
    EXPECT_TRUE(S_ISREG(st.st_mode));
    EXPECT_EQ(st.st_size, 4096);
    EXPECT_EQ(st.st_mode & 0027, 0u); /* never group-writable (0660) or world-accessible */
    EXPECT_FALSE(has_open_fd_for_path(path))
        << "Master MUST close(fd) immediately after mmap() before fork()";

    EXPECT_EQ(lht_metrics_get()->magic, LHT_METRICS_MAGIC);
    EXPECT_EQ(lht_metrics_get()->version, LHT_METRICS_VERSION);
    EXPECT_EQ(lht_metrics_get()->struct_size, LHT_METRICS_STRUCT_SIZE);
    EXPECT_EQ(lht_metrics_get()->generation, 1u);
    EXPECT_GT(lht_metrics_get()->started_at, 0u);

    /* Fork 4 workers inheriting the MAP_SHARED page with zero writable fds. */
    constexpr int kWorkers = 4;
    constexpr int kIters = 5000;
    std::vector<pid_t> pids;
    for (int w = 0; w < kWorkers; w++) {
        pid_t pid = fork();
        ASSERT_GE(pid, 0);
        if (pid == 0) {
            for (int i = 0; i < kIters; i++) {
                LHT_METRICS_INC(requests_total);
                LHT_METRICS_INC(bc_triggered_total);
                LHT_METRICS_INC(altcha_passed_total);
            }
            _exit(0);
        }
        pids.push_back(pid);
    }
    for (pid_t pid : pids) {
        int status = 0;
        ASSERT_EQ(waitpid(pid, &status, 0), pid);
        ASSERT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    }

    const uint64_t expected = static_cast<uint64_t>(kWorkers) * kIters;
    EXPECT_EQ(LHT_METRICS_LOAD(requests_total), expected);
    EXPECT_EQ(LHT_METRICS_LOAD(bc_triggered_total), expected);
    EXPECT_EQ(LHT_METRICS_LOAD(altcha_passed_total), expected);

    /* Verify an external read-only consumer sees the exact same bytes via read(). */
    int rfd = open(path.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    ASSERT_GE(rfd, 0);
    lht_metrics_shm_t snap = {};
    ssize_t n = read(rfd, &snap, sizeof(snap));
    close(rfd);
    ASSERT_EQ(n, static_cast<ssize_t>(sizeof(snap)));
    EXPECT_EQ(snap.magic, LHT_METRICS_MAGIC);
    EXPECT_EQ(snap.generation, 1u);
    EXPECT_EQ(snap.requests_total, expected);
    EXPECT_EQ(snap.bc_triggered_total, expected);
    EXPECT_EQ(snap.altcha_passed_total, expected);
}

TEST_F(MetricsTest, MasterReloadReusesInodeIncrementsGenerationAndPreservesCounters)
{
    std::string path = dir_ + "/metrics.shm";
    ASSERT_EQ(setenv("LITEHTTPD_METRICS_PATH", path.c_str(), 1), 0);

    ASSERT_EQ(lht_metrics_init_master(), 0);
    struct stat st1 = {};
    ASSERT_EQ(stat(path.c_str(), &st1), 0);
    LHT_METRICS_INC(requests_total);
    LHT_METRICS_INC(ratelimit_blocked_total);

    /* Simulate OLS graceful reload re-calling init_module(): must NEVER O_TRUNC. */
    ASSERT_EQ(lht_metrics_init_master(), 0);
    struct stat st2 = {};
    ASSERT_EQ(stat(path.c_str(), &st2), 0);
    EXPECT_EQ(st1.st_ino, st2.st_ino);
    EXPECT_EQ(lht_metrics_get()->generation, 2u);
    EXPECT_EQ(LHT_METRICS_LOAD(requests_total), 1u);
    EXPECT_EQ(LHT_METRICS_LOAD(ratelimit_blocked_total), 1u);
}

TEST_F(MetricsTest, RejectsSymlinkFifoAndTraversalFallingBackSafely)
{
    /* 1. Symlink refusal */
    std::string target = dir_ + "/real_target";
    int fd = open(target.c_str(), O_WRONLY | O_CREAT | O_EXCL, 0600);
    ASSERT_GE(fd, 0);
    ASSERT_EQ(write(fd, "sentinel", 8), 8);
    close(fd);

    std::string link_path = dir_ + "/metrics.shm";
    ASSERT_EQ(symlink(target.c_str(), link_path.c_str()), 0);
    ASSERT_EQ(setenv("LITEHTTPD_METRICS_PATH", link_path.c_str(), 1), 0);

    EXPECT_EQ(lht_metrics_init_master(), -1);
    EXPECT_EQ(lht_metrics_is_shared(), 0);
    /* Verify symlink target was untouched */
    struct stat tst = {};
    ASSERT_EQ(stat(target.c_str(), &tst), 0);
    EXPECT_EQ(tst.st_size, 8);
    /* Process-local fallback still works cleanly */
    LHT_METRICS_INC(requests_total);
    EXPECT_EQ(LHT_METRICS_LOAD(requests_total), 1u);
    unlink(link_path.c_str());

    /* 2. FIFO refusal (must NOT block on open!) */
    std::string fifo_path = dir_ + "/metrics.fifo";
    ASSERT_EQ(mkfifo(fifo_path.c_str(), 0600), 0);
    ASSERT_EQ(setenv("LITEHTTPD_METRICS_PATH", fifo_path.c_str(), 1), 0);
    EXPECT_EQ(lht_metrics_init_master(), -1);
    EXPECT_EQ(lht_metrics_is_shared(), 0);

    /* 3. Traversal & relative paths */
    ASSERT_EQ(setenv("LITEHTTPD_METRICS_PATH", "relative/metrics.shm", 1), 0);
    EXPECT_EQ(lht_metrics_init_master(), -1);
    std::string trav = dir_ + "/../metrics.shm";
    ASSERT_EQ(setenv("LITEHTTPD_METRICS_PATH", trav.c_str(), 1), 0);
    EXPECT_EQ(lht_metrics_init_master(), -1);
}

TEST_F(MetricsTest, ReplacesCorruptRegularFileAtomically)
{
    std::string path = dir_ + "/metrics.shm";
    int fd = open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL, 0600);
    ASSERT_GE(fd, 0);
    ASSERT_EQ(write(fd, "badheader", 9), 9);
    close(fd);

    ASSERT_EQ(setenv("LITEHTTPD_METRICS_PATH", path.c_str(), 1), 0);
    ASSERT_EQ(lht_metrics_init_master(), 0);
    EXPECT_EQ(lht_metrics_is_shared(), 1);
    EXPECT_EQ(lht_metrics_get()->magic, LHT_METRICS_MAGIC);
    EXPECT_EQ(lht_metrics_get()->generation, 1u);
    EXPECT_EQ(lht_metrics_get()->feature_flags, LHT_METRICS_FEAT_CL6 | LHT_METRICS_FEAT_CL7 |
                                                    LHT_METRICS_FEAT_CL8 | LHT_METRICS_FEAT_CL9 |
                                                    LHT_METRICS_FEAT_CL10);
}

TEST_F(MetricsTest, RollingUpgradeFromV270ZeroesCacheline6AndPreservesInode)
{
    std::string path = dir_ + "/metrics.shm";
    lht_metrics_shm_t legacy = {};
    legacy.magic = LHT_METRICS_MAGIC;
    legacy.version = LHT_METRICS_VERSION;
    legacy.struct_size = LHT_METRICS_STRUCT_SIZE;
    legacy.generation = 3u;
    legacy.started_at = 1700000000u;
    legacy.feature_flags = 0u; /* pre-v2.8.0 page */
    legacy.requests_total = 777u;
    /* Deliberate non-zero stale bytes in Cacheline 6, 7, 8 & 9 to prove explicit zeroing */
    legacy.auth_cache_hits_total = 0xDEADBEEFULL;
    legacy.esi_includes_chunked_total = 0xCAFEBABEULL;
    legacy.policy_sig_verified_total = 0x1122334455667788ULL;
    legacy.ai_policy_challenged_total = 0x8877665544332211ULL;
    legacy.verified_bot_rfc9421_total = 0xAAAABBBBCCCCDDDDULL;
    legacy.bot_score_high_total = 0x123456789ABCDEF0ULL;
    legacy.policy_epoch = 0xFEEDFACE12345678ULL;
    legacy.dir_plan_hits_total = 0x0102030405060708ULL;
    legacy.stat_cache_hits_total = 0x1111222233334444ULL;
    legacy.stat_cache_neg_hits_total = 0x5555666677778888ULL;

    int fd = open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL, 0600);
    ASSERT_GE(fd, 0);
    ASSERT_EQ(write(fd, &legacy, sizeof(legacy)), (ssize_t)sizeof(legacy));
    close(fd);

    struct stat before = {};
    ASSERT_EQ(stat(path.c_str(), &before), 0);

    ASSERT_EQ(setenv("LITEHTTPD_METRICS_PATH", path.c_str(), 1), 0);
    ASSERT_EQ(lht_metrics_init_master(), 0);
    ASSERT_EQ(lht_metrics_is_shared(), 1);

    struct stat after = {};
    ASSERT_EQ(stat(path.c_str(), &after), 0);
    EXPECT_EQ(before.st_ino, after.st_ino) << "Must reuse existing inode without O_TRUNC";
    EXPECT_EQ(lht_metrics_get()->generation, 4u);
    EXPECT_EQ(lht_metrics_get()->feature_flags, LHT_METRICS_FEAT_CL6 | LHT_METRICS_FEAT_CL7 |
                                                    LHT_METRICS_FEAT_CL8 | LHT_METRICS_FEAT_CL9 |
                                                    LHT_METRICS_FEAT_CL10);
    EXPECT_EQ(LHT_METRICS_LOAD(requests_total), 777u);
    EXPECT_EQ(LHT_METRICS_LOAD(auth_cache_hits_total), 0u);
    EXPECT_EQ(LHT_METRICS_LOAD(auth_cache_misses_total), 0u);
    EXPECT_EQ(LHT_METRICS_LOAD(firewalld_notify_errors_total), 0u);
    EXPECT_EQ(LHT_METRICS_LOAD(altcha_table_saturated_total), 0u);
    EXPECT_EQ(LHT_METRICS_LOAD(esi_includes_chunked_total), 0u);
    EXPECT_EQ(LHT_METRICS_LOAD(policy_sig_verified_total), 0u);
    EXPECT_EQ(LHT_METRICS_LOAD(policy_sig_failed_total), 0u);
    EXPECT_EQ(LHT_METRICS_LOAD(policy_parse_errors_total), 0u);
    EXPECT_EQ(LHT_METRICS_LOAD(policy_lkg_fallback_total), 0u);
    EXPECT_EQ(LHT_METRICS_LOAD(ai_policy_allowed_total), 0u);
    EXPECT_EQ(LHT_METRICS_LOAD(ai_policy_denied_total), 0u);
    EXPECT_EQ(LHT_METRICS_LOAD(ai_policy_payment_total), 0u);
    EXPECT_EQ(LHT_METRICS_LOAD(ai_policy_challenged_total), 0u);
    EXPECT_EQ(LHT_METRICS_LOAD(verified_bot_rfc9421_total), 0u);
    EXPECT_EQ(LHT_METRICS_LOAD(verified_bot_cidr_total), 0u);
    EXPECT_EQ(LHT_METRICS_LOAD(verified_bot_spoofed_total), 0u);
    EXPECT_EQ(LHT_METRICS_LOAD(verified_bot_sig_failed_total), 0u);
    EXPECT_EQ(LHT_METRICS_LOAD(verified_bot_replay_blocked_total), 0u);
    EXPECT_EQ(LHT_METRICS_LOAD(bot_score_high_total), 0u);
    EXPECT_EQ(lht_metrics_policy_epoch_load(), 0u);
    EXPECT_EQ(LHT_METRICS_LOAD(dir_plan_hits_total), 0u);
    EXPECT_EQ(LHT_METRICS_LOAD(stat_cache_hits_total), 0u);
    EXPECT_EQ(LHT_METRICS_LOAD(stat_cache_neg_hits_total), 0u);

    /* Subsequent reload on an already-CL9 page must preserve active CL7, CL8 & CL9 counters! */
    LHT_METRICS_INC(policy_sig_verified_total);
    LHT_METRICS_INC(ai_policy_payment_total);
    LHT_METRICS_INC(verified_bot_rfc9421_total);
    LHT_METRICS_INC(bot_score_high_total);
    (void)lht_metrics_policy_epoch_bump();
    LHT_METRICS_INC(dir_plan_hits_total);
    LHT_METRICS_INC(stat_cache_hits_total);
    LHT_METRICS_INC(stat_cache_neg_hits_total);
    ASSERT_EQ(lht_metrics_init_master(), 0);
    EXPECT_EQ(lht_metrics_get()->generation, 5u);
    EXPECT_EQ(LHT_METRICS_LOAD(policy_sig_verified_total), 1u);
    EXPECT_EQ(LHT_METRICS_LOAD(ai_policy_payment_total), 1u);
    EXPECT_EQ(LHT_METRICS_LOAD(verified_bot_rfc9421_total), 1u);
    EXPECT_EQ(LHT_METRICS_LOAD(bot_score_high_total), 1u);
    EXPECT_EQ(lht_metrics_policy_epoch_load(), 1u);
    EXPECT_EQ(LHT_METRICS_LOAD(dir_plan_hits_total), 1u);
    EXPECT_EQ(LHT_METRICS_LOAD(stat_cache_hits_total), 1u);
    EXPECT_EQ(LHT_METRICS_LOAD(stat_cache_neg_hits_total), 1u);
}

TEST_F(MetricsTest, RollingUpgradeFromCl8ZeroesOnlyCacheline9AndPreservesCl8)
{
    std::string path = dir_ + "/metrics_cl8.shm";
    lht_metrics_shm_t cl8 = {};
    cl8.magic = LHT_METRICS_MAGIC;
    cl8.version = LHT_METRICS_VERSION;
    cl8.struct_size = LHT_METRICS_STRUCT_SIZE;
    cl8.generation = 7u;
    cl8.started_at = 1700000000u;
    cl8.feature_flags = LHT_METRICS_FEAT_CL6 | LHT_METRICS_FEAT_CL7 | LHT_METRICS_FEAT_CL8;
    cl8.requests_total = 42u;
    cl8.verified_bot_rfc9421_total = 99u;
    cl8.bot_score_high_total = 13u;
    /* Deliberate non-zero garbage in CL9 */
    cl8.policy_epoch = 0xBAD0BEEFULL;
    cl8.dir_plan_hits_total = 0xBAD1BEEFULL;
    cl8.stat_cache_hits_total = 0xBAD2BEEFULL;
    cl8.stat_cache_neg_hits_total = 0xBAD3BEEFULL;
    cl8._pad9[0] = 0xDEADBEEFULL;

    int fd = open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL, 0600);
    ASSERT_GE(fd, 0);
    ASSERT_EQ(write(fd, &cl8, sizeof(cl8)), (ssize_t)sizeof(cl8));
    close(fd);

    ASSERT_EQ(setenv("LITEHTTPD_METRICS_PATH", path.c_str(), 1), 0);
    ASSERT_EQ(lht_metrics_init_master(), 0);
    EXPECT_EQ(lht_metrics_get()->generation, 8u);
    EXPECT_EQ(lht_metrics_get()->feature_flags, LHT_METRICS_FEAT_CL6 | LHT_METRICS_FEAT_CL7 |
                                                    LHT_METRICS_FEAT_CL8 | LHT_METRICS_FEAT_CL9 |
                                                    LHT_METRICS_FEAT_CL10);
    EXPECT_EQ(LHT_METRICS_LOAD(requests_total), 42u);
    EXPECT_EQ(LHT_METRICS_LOAD(verified_bot_rfc9421_total), 99u);
    EXPECT_EQ(LHT_METRICS_LOAD(bot_score_high_total), 13u);
    EXPECT_EQ(lht_metrics_policy_epoch_load(), 0u);
    EXPECT_EQ(LHT_METRICS_LOAD(dir_plan_hits_total), 0u);
    EXPECT_EQ(LHT_METRICS_LOAD(stat_cache_hits_total), 0u);
    EXPECT_EQ(LHT_METRICS_LOAD(stat_cache_neg_hits_total), 0u);
    EXPECT_EQ(lht_metrics_get()->_pad9[0], 0u);
}

TEST_F(MetricsTest, RollingUpgradeFromCl9ZeroesOnlyCacheline10AndPreservesCl9)
{
    std::string path = dir_ + "/metrics_cl9.shm";
    lht_metrics_shm_t cl9 = {};
    cl9.magic = LHT_METRICS_MAGIC;
    cl9.version = LHT_METRICS_VERSION;
    cl9.struct_size = LHT_METRICS_STRUCT_SIZE;
    cl9.generation = 9u;
    cl9.started_at = 1700000000u;
    cl9.feature_flags =
        LHT_METRICS_FEAT_CL6 | LHT_METRICS_FEAT_CL7 | LHT_METRICS_FEAT_CL8 | LHT_METRICS_FEAT_CL9;
    cl9.policy_epoch = 17u;
    cl9.dir_plan_hits_total = 123u;
    cl9.edge_auth_pass = 0xBAD0BEEFULL;
    cl9.edge_auth_deny = 0xBAD1BEEFULL;
    cl9.edge_auth_ratelimit = 0xBAD2BEEFULL;
    cl9._pad10[0] = 0xDEADBEEFULL;

    int fd = open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL, 0600);
    ASSERT_GE(fd, 0);
    ASSERT_EQ(write(fd, &cl9, sizeof(cl9)), (ssize_t)sizeof(cl9));
    close(fd);

    ASSERT_EQ(setenv("LITEHTTPD_METRICS_PATH", path.c_str(), 1), 0);
    ASSERT_EQ(lht_metrics_init_master(), 0);
    EXPECT_EQ(lht_metrics_get()->generation, 10u);
    EXPECT_EQ(lht_metrics_get()->feature_flags, LHT_METRICS_FEAT_CL6 | LHT_METRICS_FEAT_CL7 |
                                                    LHT_METRICS_FEAT_CL8 | LHT_METRICS_FEAT_CL9 |
                                                    LHT_METRICS_FEAT_CL10);
    EXPECT_EQ(lht_metrics_policy_epoch_load(), 17u);
    EXPECT_EQ(LHT_METRICS_LOAD(dir_plan_hits_total), 123u);
    EXPECT_EQ(LHT_METRICS_LOAD(edge_auth_pass), 0u);
    EXPECT_EQ(LHT_METRICS_LOAD(edge_auth_deny), 0u);
    EXPECT_EQ(LHT_METRICS_LOAD(edge_auth_ratelimit), 0u);
    EXPECT_EQ(lht_metrics_get()->_pad10[0], 0u);
}

} // namespace
