/**
 * test_mod_config.cpp - Unit tests for OLS 1.9.6 native `module litehttpd_htaccess`
 * lsi_confparser_t ABI, prefix-safe config_keys, fail-closed validation,
 * AllowOverride None + reload invalidation, duplicate singletons, leak checks,
 * and RateLimit window suffixes.
 */
#include <gtest/gtest.h>

#include <climits>
#include <cstdlib>
#include <cstring>
#include <strings.h>
#include <filesystem>
#include <fstream>
#include <string>
#include <utility>
#include <vector>

#include "mock_lsiapi.h"

extern "C" {
#include "../../src/mod_htaccess_internal.h"
#include "htaccess_dir_plan.h"
#include "htaccess_exec_ratelimit.h"
#include "htaccess_mod_config.h"
#include "htaccess_policy_integrity.h"
extern lsi_module_t MNAME;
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

static const htaccess_directive_t *find_last_dir(const htaccess_directive_t *head,
                                                 directive_type_t type)
{
    const htaccess_directive_t *found = nullptr;
    for (const htaccess_directive_t *d = head; d; d = d->next) {
        if (d->type == type)
            found = d;
    }
    return found;
}

static int count_dirs_of_type(const htaccess_directive_t *head, directive_type_t type)
{
    int count = 0;
    for (const htaccess_directive_t *d = head; d; d = d->next) {
        if (d->type == type)
            count++;
    }
    return count;
}

/* Exact simulation of upstream OLS 1.9.6 `ModuleConfig::getKeyIndex`. */
static int ols_get_key_index(lsi_config_key_t *keys, const char *key, size_t key_len)
{
    for (int i = 0; keys[i].config_key != nullptr; ++i) {
        if (strncasecmp(keys[i].config_key, key, key_len) == 0)
            return i;
    }
    return -1;
}

struct ParamList {
    std::vector<std::string> storage;
    std::vector<module_param_info_t> items;

    static ParamList build(const std::vector<std::pair<std::string, std::string>> &kvs)
    {
        ParamList pl;
        pl.storage.reserve(kvs.size());
        pl.items.reserve(kvs.size());
        for (const auto &kv : kvs) {
            int idx = ols_get_key_index(MNAME.config_parser->config_keys, kv.first.c_str(),
                                        kv.first.size());
            EXPECT_GE(idx, 0) << "key missing from lht_mod_config_keys: " << kv.first;
            pl.storage.push_back(kv.second);
        }
        for (size_t i = 0; i < kvs.size(); ++i) {
            int idx = ols_get_key_index(MNAME.config_parser->config_keys, kvs[i].first.c_str(),
                                        kvs[i].first.size());
            module_param_info_t info{};
            info.key_index = static_cast<uint16_t>(idx < 0 ? 0 : idx);
            info.val_len = static_cast<uint16_t>(pl.storage[i].size());
            info.val = const_cast<char *>(pl.storage[i].data());
            pl.items.push_back(info);
        }
        return pl;
    }

    void *parse(int level = LSI_CFG_SERVER, void *initial = nullptr,
                const char *name = "litehttpd_htaccess")
    {
        return lht_mod_parse_config(items.empty() ? nullptr : items.data(),
                                    static_cast<int>(items.size()), initial, level, name);
    }
};

class ModConfigTest : public ::testing::Test {
  protected:
    std::string doc_root_;

    void SetUp() override
    {
        unsetenv("HTACCESS_STAT_CACHE_TTL_MS");
        unsetenv("LITEHTTPD_POLICY_SIGNING");
        unsetenv("HTACCESS_ALLOW_OVERRIDE");
        lht_mod_config_reset_for_test();
        htaccess_dir_plan_cache_clear();
        policy_integrity_reset_for_test();
        doc_root_ = make_temp_dir("lht_modcfg");
        ASSERT_FALSE(doc_root_.empty());
    }

    void TearDown() override
    {
        unsetenv("HTACCESS_STAT_CACHE_TTL_MS");
        unsetenv("LITEHTTPD_POLICY_SIGNING");
        unsetenv("HTACCESS_ALLOW_OVERRIDE");
        lht_mod_config_reset_for_test();
        htaccess_dir_plan_cache_clear();
        policy_integrity_reset_for_test();
        if (!doc_root_.empty()) {
            std::error_code ec;
            fs::remove_all(doc_root_, ec);
        }
    }
};

TEST_F(ModConfigTest, ModuleDescriptorAndOlsConfigKeysHaveZeroPrefixCollisions)
{
    ASSERT_NE(MNAME.config_parser, nullptr);
    EXPECT_EQ(MNAME.config_parser->parse_config, lht_mod_parse_config);
    EXPECT_EQ(MNAME.config_parser->free_config, lht_mod_free_config);
    ASSERT_NE(MNAME.config_parser->config_keys, nullptr);
    EXPECT_EQ(MNAME.config_parser->config_keys, lht_mod_config_keys);

    lsi_config_key_t *keys = MNAME.config_parser->config_keys;
    int count = 0;
    for (int i = 0; keys[i].config_key != nullptr; ++i) {
        EXPECT_GT(keys[i].id, 0u) << "OLS checkConfigKeys mutates id==0";
        EXPECT_EQ(keys[i].level, static_cast<uint16_t>(LSI_CFG_SERVER));
        size_t len = strlen(keys[i].config_key);
        int resolved = ols_get_key_index(keys, keys[i].config_key, len);
        EXPECT_EQ(resolved, i) << "Prefix collision for key '" << keys[i].config_key
                               << "': OLS matched index " << resolved << " ('"
                               << (resolved >= 0 ? keys[resolved].config_key : "none") << "')";
        count++;
    }
    EXPECT_EQ(keys[count].config_key, nullptr);
    EXPECT_EQ(keys[count].id, 0u);
    EXPECT_EQ(keys[count].level, 0u);

    /* Ensure every key referenced by admin/internal/olsconf/defense.go is registered. */
    const std::vector<std::string> defense_go_keys = {
        "HTAccessStatCacheTTL",
        "HTACCESS_STAT_CACHE_TTL_MS",
        "BotChallenge",
        "BotChallengeMode",
        "BotChallengeProvider",
        "BotChallengeDifficulty",
        "BotChallengeTTL",
        "BotChallengeAction",
        "BotChallengeEscalate",
        "BotChallengePreset",
        "ALTCHA",
        "ALTCHAMaxNumber",
        "ALTCHAInvisible",
        "RateLimit",
        "BruteForceProtection",
        "BruteForceAllowedAttempts",
        "BruteForceWindow",
        "BruteForceAction",
        "AIPolicy",
        "AIPolicySignal",
        "AIPolicyVerify",
        "VerifiedBot",
        "VerifiedBotSigPolicy",
        "PolicySignMode",
        "LITEHTTPD_POLICY_SIGNING",
    };
    for (const auto &k : defense_go_keys) {
        int idx = ols_get_key_index(keys, k.c_str(), k.size());
        ASSERT_GE(idx, 0) << "Missing key in lht_mod_config_keys: " << k;
        EXPECT_EQ(strcasecmp(keys[idx].config_key, k.c_str()), 0)
            << "Key mismatch for '" << k << "', got '" << keys[idx].config_key << "'";
    }
}

TEST_F(ModConfigTest, ParseAllSupportedKeysWithCommentsAndServerLevelPublishing)
{
    auto pl = ParamList::build({
        {"HTAccessStatCacheTTL", "750 # cache ms"},
        {"PolicySignMode", "enforce # maps to enforce-root"},
        {"BotChallenge", "On"},
        {"BotChallengeMode", "on-demand"},
        {"BotChallengeProvider", "altcha"},
        {"BotChallengeDifficulty", "18"},
        {"BotChallengeTTL", "3600"},
        {"BotChallengeAction", "challenge"},
        {"BotChallengeEscalate", "firewall"},
        {"BotChallengePreset", "wp-login"},
        {"BotChallengePreset", "ai-bots"},
        {"ALTCHAMaxNumber", "250000"},
        {"ALTCHAInvisible", "On"},
        {"RateLimit", "120 60"},
        {"BruteForceProtection", "On"},
        {"BruteForceAllowedAttempts", "5"},
        {"BruteForceWindow", "300"},
        {"BruteForceAction", "challenge"},
        {"AIPolicy", "search=allow ai-train=deny ai-input=deny # default ai rules"},
        {"AIPolicySignal", "On"},
        {"AIPolicyVerify", "spoof-deny"},
        {"VerifiedBot", "On"},
        {"VerifiedBotSigPolicy", "strict"},
    });

    /* Non-server levels MUST NOT publish to global snapshot. */
    void *vh_cfg = pl.parse(LSI_CFG_VHOST);
    ASSERT_NE(vh_cfg, nullptr);
    int has_ttl = 0;
    int ttl = -1;
    lht_mod_config_get_stat_cache_ttl_ms(&has_ttl, &ttl);
    EXPECT_EQ(has_ttl, 0);
    EXPECT_EQ(lht_mod_config_has_default_directives(), 0);
    lht_mod_free_config(vh_cfg);

    /* Server level publishes cleanly. */
    void *cfg = pl.parse(LSI_CFG_SERVER);
    ASSERT_NE(cfg, nullptr);

    lht_mod_config_get_stat_cache_ttl_ms(&has_ttl, &ttl);
    EXPECT_EQ(has_ttl, 1);
    EXPECT_EQ(ttl, 750);

    int has_mode = 0;
    policy_signing_mode_t mode = POLICY_SIGN_OFF;
    lht_mod_config_get_policy_sign_mode(&has_mode, &mode);
    EXPECT_EQ(has_mode, 1);
    EXPECT_EQ(mode, POLICY_SIGN_ENFORCE_ROOT);

    int had_defaults = 0;
    htaccess_directive_t *dirs = lht_mod_config_clone_default_directives_ex(&had_defaults);
    EXPECT_EQ(had_defaults, 1);
    ASSERT_NE(dirs, nullptr);

    const auto *bc = find_last_dir(dirs, DIR_BOT_CHALLENGE);
    ASSERT_NE(bc, nullptr);
    EXPECT_STREQ(bc->value, "on");

    const auto *bcm = find_last_dir(dirs, DIR_BOT_CHALLENGE_MODE);
    ASSERT_NE(bcm, nullptr);
    EXPECT_STREQ(bcm->value, "on-demand");

    const auto *bcp = find_last_dir(dirs, DIR_BOT_CHALLENGE_PROVIDER);
    ASSERT_NE(bcp, nullptr);
    EXPECT_STREQ(bcp->value, "altcha");

    const auto *bcd = find_last_dir(dirs, DIR_BOT_CHALLENGE_DIFFICULTY);
    ASSERT_NE(bcd, nullptr);
    EXPECT_STREQ(bcd->value, "18");

    const auto *bct = find_last_dir(dirs, DIR_BOT_CHALLENGE_TTL);
    ASSERT_NE(bct, nullptr);
    EXPECT_STREQ(bct->value, "3600");

    const auto *bca = find_last_dir(dirs, DIR_BOT_CHALLENGE_ACTION);
    ASSERT_NE(bca, nullptr);
    EXPECT_STREQ(bca->value, "challenge");

    const auto *bce = find_last_dir(dirs, DIR_BOT_CHALLENGE_ESCALATE);
    ASSERT_NE(bce, nullptr);
    EXPECT_STREQ(bce->value, "firewall");

    EXPECT_EQ(count_dirs_of_type(dirs, DIR_BOT_CHALLENGE_PRESET), 2);

    const auto *amn = find_last_dir(dirs, DIR_ALTCHA_MAX_NUMBER);
    ASSERT_NE(amn, nullptr);
    EXPECT_STREQ(amn->value, "250000");

    const auto *ai_inv = find_last_dir(dirs, DIR_ALTCHA_INVISIBLE);
    ASSERT_NE(ai_inv, nullptr);
    EXPECT_STREQ(ai_inv->value, "on");

    const auto *rl = find_last_dir(dirs, DIR_RATE_LIMIT);
    ASSERT_NE(rl, nullptr);
    EXPECT_STREQ(rl->value, "120/60");

    const auto *bfp = find_last_dir(dirs, DIR_BRUTE_FORCE_PROTECTION);
    ASSERT_NE(bfp, nullptr);
    EXPECT_EQ(bfp->data.brute_force.enabled, 1);

    const auto *bfa = find_last_dir(dirs, DIR_BRUTE_FORCE_ALLOWED_ATTEMPTS);
    ASSERT_NE(bfa, nullptr);
    EXPECT_EQ(bfa->data.brute_force.allowed_attempts, 5);

    const auto *bfw = find_last_dir(dirs, DIR_BRUTE_FORCE_WINDOW);
    ASSERT_NE(bfw, nullptr);
    EXPECT_EQ(bfw->data.brute_force.window_sec, 300);

    const auto *bfact = find_last_dir(dirs, DIR_BRUTE_FORCE_ACTION);
    ASSERT_NE(bfact, nullptr);
    EXPECT_EQ(bfact->data.brute_force.action, BF_ACTION_CHALLENGE);

    ASSERT_NE(find_last_dir(dirs, DIR_AI_POLICY), nullptr);
    const auto *ais = find_last_dir(dirs, DIR_AI_POLICY_SIGNAL);
    ASSERT_NE(ais, nullptr);
    EXPECT_EQ(ais->data.ai_policy.signal_on, 1);
    const auto *aiv = find_last_dir(dirs, DIR_AI_POLICY_VERIFY);
    ASSERT_NE(aiv, nullptr);
    EXPECT_EQ(aiv->data.ai_policy.verify_mode, 1);

    const auto *vb = find_last_dir(dirs, DIR_VERIFIED_BOT);
    ASSERT_NE(vb, nullptr);
    EXPECT_EQ(vb->data.verified_bot.enabled, 1);
    const auto *vbs = find_last_dir(dirs, DIR_VERIFIED_BOT_SIG_POLICY);
    ASSERT_NE(vbs, nullptr);
    EXPECT_EQ(vbs->data.verified_bot.sig_policy, 0);

    htaccess_directives_free(dirs);

    /* OLS calls parse_config with param_count == 0 at LSI_CFG_SERVER to reset defaults. */
    void *reset_cfg = lht_mod_parse_config(nullptr, 0, nullptr, LSI_CFG_SERVER, "m");
    ASSERT_NE(reset_cfg, nullptr);
    lht_mod_config_get_stat_cache_ttl_ms(&has_ttl, &ttl);
    EXPECT_EQ(has_ttl, 0);
    lht_mod_config_get_policy_sign_mode(&has_mode, &mode);
    EXPECT_EQ(has_mode, 0);
    EXPECT_EQ(lht_mod_config_has_default_directives(), 0);

    /* Freeing superseded cfg must NOT clear reset_cfg. */
    lht_mod_free_config(cfg);
    lht_mod_free_config(reset_cfg);
}

TEST_F(ModConfigTest, MalformedParamsEmbeddedNulAndOversizedPreserveKnownGoodSnapshot)
{
    auto good_pl = ParamList::build({
        {"HTAccessStatCacheTTL", "750"},
        {"PolicySignMode", "enforce-root"},
        {"BotChallenge", "On"},
        {"BotChallengeDifficulty", "16"},
        {"RateLimit", "30/10 burst=5 action=throttle"},
    });
    void *good_cfg = good_pl.parse(LSI_CFG_SERVER);
    ASSERT_NE(good_cfg, nullptr);
    uint64_t good_gen = lht_mod_config_generation();

    auto assert_good_preserved = [&]() {
        EXPECT_EQ(lht_mod_config_generation(), good_gen);
        int has_ttl = 0;
        int ttl = -1;
        lht_mod_config_get_stat_cache_ttl_ms(&has_ttl, &ttl);
        EXPECT_EQ(has_ttl, 1);
        EXPECT_EQ(ttl, 750);

        int has_mode = 0;
        policy_signing_mode_t mode = POLICY_SIGN_OFF;
        lht_mod_config_get_policy_sign_mode(&has_mode, &mode);
        EXPECT_EQ(has_mode, 1);
        EXPECT_EQ(mode, POLICY_SIGN_ENFORCE_ROOT);

        htaccess_directive_t *dirs = lht_mod_config_clone_default_directives();
        ASSERT_NE(dirs, nullptr);
        const auto *bc = find_last_dir(dirs, DIR_BOT_CHALLENGE);
        ASSERT_NE(bc, nullptr);
        EXPECT_STREQ(bc->value, "on");
        const auto *bcd = find_last_dir(dirs, DIR_BOT_CHALLENGE_DIFFICULTY);
        ASSERT_NE(bcd, nullptr);
        EXPECT_STREQ(bcd->value, "16");
        htaccess_directives_free(dirs);
    };

    /* Various invalid values must all fail closed and leave known-good intact. */
    const std::vector<std::pair<std::string, std::string>> bad_cases = {
        {"HTAccessStatCacheTTL", "-5"},
        {"HTAccessStatCacheTTL", "99999"},
        {"PolicySignMode", "bogus"},
        {"BotChallengeDifficulty", "7"},
        {"BotChallengeDifficulty", "25"},
        {"RateLimit", "10\x07 60"},
        {"RateLimit", "10/1d"},
        {"RateLimit", "10/60 action=invalid"},
        {"BruteForceProtection", "maybe"},
        {"BruteForceAllowedAttempts", "0"},
        {"BruteForceWindow", "0"},
        {"BruteForceAction", "ban-forever"},
        {"AIPolicy", "bogus=allow"},
        {"AIPolicy", "search=allow search=deny"},
        {"AIPolicySignal", "yes"},
        {"AIPolicyVerify", "unknown"},
        {"VerifiedBot", "true"},
        {"VerifiedBotSigPolicy", "lenient"},
        {"BotChallenge", "# comment only"},
        {"AIPolicy", std::string(LHT_MOD_CFG_MAX_VALUE_LEN + 10u, 'a')},
    };
    for (const auto &bad : bad_cases) {
        auto bad_pl = ParamList::build({{"BotChallenge", "Off"}, bad});
        EXPECT_EQ(bad_pl.parse(LSI_CFG_SERVER), nullptr)
            << "Expected rejection for " << bad.first << "=" << bad.second;
        assert_good_preserved();
    }

    /* Embedded NUL inside val_len must fail closed and preserve known-good. */
    std::string nul_val("100\0extra", 9);
    int ttl_idx = ols_get_key_index(MNAME.config_parser->config_keys, "HTAccessStatCacheTTL", 20);
    ASSERT_GE(ttl_idx, 0);
    module_param_info_t nul_param{};
    nul_param.key_index = static_cast<uint16_t>(ttl_idx);
    nul_param.val_len = static_cast<uint16_t>(nul_val.size());
    nul_param.val = const_cast<char *>(nul_val.data());
    EXPECT_EQ(lht_mod_parse_config(&nul_param, 1, nullptr, LSI_CFG_SERVER, "m"), nullptr);
    assert_good_preserved();

    /* Out-of-bounds key_index and NULL params with positive count must fail closed. */
    module_param_info_t oob_param{};
    oob_param.key_index = 9999;
    oob_param.val_len = 2;
    char on_val[] = "On";
    oob_param.val = on_val;
    EXPECT_EQ(lht_mod_parse_config(&oob_param, 1, nullptr, LSI_CFG_SERVER, "m"), nullptr);
    assert_good_preserved();
    EXPECT_EQ(lht_mod_parse_config(nullptr, 1, nullptr, LSI_CFG_SERVER, "m"), nullptr);
    assert_good_preserved();

    /* Valid reload replaces known-good; freeing old good_cfg must NOT clear new snapshot. */
    auto reload_pl =
        ParamList::build({{"HTAccessStatCacheTTL", "5000"}, {"PolicySignMode", "warn"}});
    void *new_cfg = reload_pl.parse(LSI_CFG_SERVER);
    ASSERT_NE(new_cfg, nullptr);
    lht_mod_free_config(good_cfg);

    int has_ttl = 0;
    int ttl = -1;
    lht_mod_config_get_stat_cache_ttl_ms(&has_ttl, &ttl);
    EXPECT_EQ(has_ttl, 1);
    EXPECT_EQ(ttl, 5000);
    int has_mode = 0;
    policy_signing_mode_t mode = POLICY_SIGN_OFF;
    lht_mod_config_get_policy_sign_mode(&has_mode, &mode);
    EXPECT_EQ(has_mode, 1);
    EXPECT_EQ(mode, POLICY_SIGN_VERIFY);

    lht_mod_free_config(new_cfg);
}

TEST_F(ModConfigTest, EnvVarPrecedenceAndAlignedPolicySignModes)
{
    auto pl = ParamList::build({
        {"HTAccessStatCacheTTL", "420"},
        {"PolicySignMode", "enforce-root"},
    });
    void *cfg = pl.parse(LSI_CFG_SERVER);
    ASSERT_NE(cfg, nullptr);

    EXPECT_EQ(htaccess_stat_cache_ttl_ms(), 420);
    policy_integrity_cfg_t pcfg{};
    ASSERT_EQ(policy_integrity_load_cfg(nullptr, &pcfg), 0);
    EXPECT_EQ(pcfg.sign_mode, POLICY_SIGN_ENFORCE_ROOT);

    setenv("HTACCESS_STAT_CACHE_TTL_MS", "0", 1);
    setenv("LITEHTTPD_POLICY_SIGNING", "off", 1);
    EXPECT_EQ(htaccess_stat_cache_ttl_ms(), 0);
    ASSERT_EQ(policy_integrity_load_cfg(nullptr, &pcfg), 0);
    EXPECT_EQ(pcfg.sign_mode, POLICY_SIGN_OFF);

    setenv("LITEHTTPD_POLICY_SIGNING", "warn", 1);
    ASSERT_EQ(policy_integrity_load_cfg(nullptr, &pcfg), 0);
    EXPECT_EQ(pcfg.sign_mode, POLICY_SIGN_VERIFY);

    setenv("LITEHTTPD_POLICY_SIGNING", "enforce", 1);
    ASSERT_EQ(policy_integrity_load_cfg(nullptr, &pcfg), 0);
    EXPECT_EQ(pcfg.sign_mode, POLICY_SIGN_ENFORCE_ROOT);

    unsetenv("HTACCESS_STAT_CACHE_TTL_MS");
    unsetenv("LITEHTTPD_POLICY_SIGNING");
    EXPECT_EQ(htaccess_stat_cache_ttl_ms(), 420);
    ASSERT_EQ(policy_integrity_load_cfg(nullptr, &pcfg), 0);
    EXPECT_EQ(pcfg.sign_mode, POLICY_SIGN_ENFORCE_ROOT);

    lht_mod_free_config(cfg);
}

TEST_F(ModConfigTest, AllowOverrideNoneReloadInvalidationAndDuplicateSingletonsAndLeakCheck)
{
    auto pl1 = ParamList::build({
        {"BotChallenge", "Off"},
        {"BotChallenge", "On"},
        {"BotChallengeDifficulty", "20"},
        {"RateLimit", "100/1m"},
        {"VerifiedBot", "On"},
        {"AIPolicySignal", "On"},
        {"AIPolicy", "search=allow"},
        {"AIPolicy", "ai-train=deny"},
    });
    void *c1 = pl1.parse(LSI_CFG_SERVER);
    ASSERT_NE(c1, nullptr);

    /* Duplicate singletons in compiled defaults must deduplicate (last value wins). */
    htaccess_directive_t *def1 = lht_mod_config_clone_default_directives();
    ASSERT_NE(def1, nullptr);
    EXPECT_EQ(count_dirs_of_type(def1, DIR_BOT_CHALLENGE), 1);
    EXPECT_STREQ(find_last_dir(def1, DIR_BOT_CHALLENGE)->value, "on");
    EXPECT_EQ(count_dirs_of_type(def1, DIR_AI_POLICY), 1);
    EXPECT_EQ(find_last_dir(def1, DIR_AI_POLICY)->data.ai_policy.train_act, LHT_AI_ACT_DENY);
    EXPECT_EQ(find_last_dir(def1, DIR_AI_POLICY)->data.ai_policy.search_act, LHT_AI_ACT_UNSET);
    htaccess_directives_free(def1);

    std::string empty_sub = doc_root_ + "/empty_site";
    fs::create_directories(empty_sub);

    /* 1. AllowOverride None still applies global defaults and invalidates on reload. */
    MockSession ao_sess;
    ao_sess.add_env_var("HTACCESS_ALLOW_OVERRIDE", "None");
    int err = 0;
    const htaccess_dir_plan_t *p_ao1 =
        htaccess_dirwalk_plan_get(ao_sess.handle(), doc_root_.c_str(), empty_sub.c_str(), &err);
    ASSERT_EQ(err, 0);
    ASSERT_NE(p_ao1, nullptr);
    EXPECT_EQ(p_ao1->is_negative, 0);
    ASSERT_NE(p_ao1->directives, nullptr);
    EXPECT_STREQ(find_last_dir(p_ao1->directives, DIR_BOT_CHALLENGE)->value, "on");
    EXPECT_STREQ(find_last_dir(p_ao1->directives, DIR_BOT_CHALLENGE_DIFFICULTY)->value, "20");
    htaccess_dir_plan_release(p_ao1);

    /* Reload global defaults and confirm cache invalidation under AllowOverride None. */
    auto pl2 = ParamList::build({
        {"BotChallenge", "On"},
        {"BotChallenge", "Off"},
        {"BotChallengeDifficulty", "14"},
        {"RateLimit", "100/2h"},
        {"AIPolicySignal", "On"},
    });
    void *c2 = pl2.parse(LSI_CFG_SERVER);
    ASSERT_NE(c2, nullptr);

    const htaccess_dir_plan_t *p_ao2 =
        htaccess_dirwalk_plan_get(ao_sess.handle(), doc_root_.c_str(), empty_sub.c_str(), &err);
    ASSERT_EQ(err, 0);
    ASSERT_NE(p_ao2, nullptr);
    ASSERT_NE(p_ao2->directives, nullptr);
    EXPECT_EQ(count_dirs_of_type(p_ao2->directives, DIR_BOT_CHALLENGE), 1);
    EXPECT_STREQ(find_last_dir(p_ao2->directives, DIR_BOT_CHALLENGE)->value, "off");
    EXPECT_STREQ(find_last_dir(p_ao2->directives, DIR_BOT_CHALLENGE_DIFFICULTY)->value, "14");
    EXPECT_STREQ(find_last_dir(p_ao2->directives, DIR_RATE_LIMIT)->value, "100/2h");
    htaccess_dir_plan_release(p_ao2);

    /* 2. Traced dirwalk under AllowOverride None also handles initialized ctx + defaults. */
    htaccess_walk_trace_t trace{};
    htaccess_directive_t *td = htaccess_dirwalk_traced(ao_sess.handle(), doc_root_.c_str(),
                                                       empty_sub.c_str(), &err, &trace);
    ASSERT_EQ(err, 0);
    ASSERT_NE(td, nullptr);
    EXPECT_EQ(trace.effective_allow_override, ALLOW_OVERRIDE_NONE);
    EXPECT_STREQ(find_last_dir(td, DIR_BOT_CHALLENGE)->value, "off");
    htaccess_directives_free(td);

    /* 3. Site .htaccess overrides duplicate parent singletons cleanly (dirwalker fix). */
    std::string dup_parent = doc_root_ + "/dup_parent";
    std::string dup_child = dup_parent + "/child";
    fs::create_directories(dup_child);
    ASSERT_TRUE(write_file(dup_parent + "/.htaccess", "BotChallenge Off\nBotChallenge On\n"));
    ASSERT_TRUE(write_file(dup_child + "/.htaccess", "BotChallenge Off\n"));

    const htaccess_dir_plan_t *p_dup =
        htaccess_dirwalk_plan_get(nullptr, doc_root_.c_str(), dup_child.c_str(), &err);
    ASSERT_EQ(err, 0);
    ASSERT_NE(p_dup, nullptr);
    ASSERT_NE(p_dup->directives, nullptr);
    EXPECT_EQ(count_dirs_of_type(p_dup->directives, DIR_BOT_CHALLENGE), 1);
    EXPECT_STREQ(find_last_dir(p_dup->directives, DIR_BOT_CHALLENGE)->value, "off");
    /* Non-overridden global directive remains active. */
    ASSERT_NE(find_last_dir(p_dup->directives, DIR_AI_POLICY_SIGNAL), nullptr);
    htaccess_dir_plan_release(p_dup);

    /* Reverse direction: child turns BotChallenge On over duplicated Off defaults. */
    std::string dup_child_on = dup_parent + "/child_on";
    fs::create_directories(dup_child_on);
    ASSERT_TRUE(write_file(dup_child_on + "/.htaccess", "BotChallenge On\n"));
    const htaccess_dir_plan_t *p_dup_on =
        htaccess_dirwalk_plan_get(nullptr, doc_root_.c_str(), dup_child_on.c_str(), &err);
    ASSERT_EQ(err, 0);
    ASSERT_NE(p_dup_on, nullptr);
    EXPECT_EQ(count_dirs_of_type(p_dup_on->directives, DIR_BOT_CHALLENGE), 1);
    EXPECT_STREQ(find_last_dir(p_dup_on->directives, DIR_BOT_CHALLENGE)->value, "on");
    htaccess_dir_plan_release(p_dup_on);

    /* 4. Early error paths with global defaults active must leak zero memory under ASan/LSan. */
    std::string traversal_target = doc_root_ + "/../escape";
    const htaccess_dir_plan_t *p_err1 =
        htaccess_dirwalk_plan_get(nullptr, doc_root_.c_str(), traversal_target.c_str(), &err);
    EXPECT_EQ(p_err1, nullptr);
    EXPECT_EQ(err, 1);

    std::string overlong_target = doc_root_ + "/" + std::string(PATH_MAX + 64u, 'x');
    const htaccess_dir_plan_t *p_err2 =
        htaccess_dirwalk_plan_get(nullptr, doc_root_.c_str(), overlong_target.c_str(), &err);
    EXPECT_EQ(p_err2, nullptr);
    EXPECT_EQ(err, 1);

    lht_mod_free_config(c1);
    lht_mod_free_config(c2);
}

TEST_F(ModConfigTest, RateLimitWindowSuffixesParsedAndInvalidRejected)
{
    ratelimit_config_t c_min = ratelimit_parse("100/1m");
    EXPECT_EQ(c_min.requests, 100);
    EXPECT_EQ(c_min.window_secs, 60);

    ratelimit_config_t c_hr = ratelimit_parse("100/2h");
    EXPECT_EQ(c_hr.requests, 100);
    EXPECT_EQ(c_hr.window_secs, 7200);

    ratelimit_config_t c_sec = ratelimit_parse("100/45s burst=10 action=throttle");
    EXPECT_EQ(c_sec.requests, 100);
    EXPECT_EQ(c_sec.window_secs, 45);
    EXPECT_EQ(c_sec.burst, 10);
    EXPECT_EQ(c_sec.action, RL_ACTION_THROTTLE);

    ratelimit_config_t c_clamp = ratelimit_parse("100/48h");
    EXPECT_EQ(c_clamp.requests, 100);
    EXPECT_EQ(c_clamp.window_secs, 86400);

    ratelimit_config_t c_bad1 = ratelimit_parse("100/1d");
    EXPECT_EQ(c_bad1.requests, 0);

    ratelimit_config_t c_bad2 = ratelimit_parse("100/1ms");
    EXPECT_EQ(c_bad2.requests, 0);
}

} // namespace
