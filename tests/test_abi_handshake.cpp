/**
 * test_abi_handshake.cpp - Unit tests for production lsiapi_shim.c ABI handshake
 *
 * Links src/lsiapi_shim.c directly (with -DHTACCESS_UNIT_TEST test seams) so the
 * real ABI negotiation, per-feature offsetof struct size bounds, legacy fallback,
 * set_req_header forwarding, and removal of the set_dir_option hack are tested
 * under ASan + LSan + UBSan.
 */
#include <gtest/gtest.h>

#include <cstdarg>
#include <cstddef>
#include <cstring>
#include <string>

extern "C" {
#include "ls.h"

typedef const litehttpd_abi_info_t *(*litehttpd_abi_info_fn_t)(void);
typedef int (*litehttpd_legacy_ext_fn_t)(void);

extern litehttpd_abi_info_fn_t lsiapi_test_abi_info_fn;
extern litehttpd_legacy_ext_fn_t lsiapi_test_legacy_ext_fn;
extern int lsiapi_test_disable_dlsym;
void lsiapi_abi_reset_for_test(void);
}

/* Provide the thread-local g_api symbol expected by lsiapi_shim.c */
__thread const lsi_api_t *g_api = nullptr;

namespace {

litehttpd_abi_info_t g_test_info{};
int g_legacy_ret = 0;
int g_set_req_header_calls = 0;
std::string g_last_req_hdr_name;
std::string g_last_req_hdr_val;
int g_set_req_env_calls = 0;
std::string g_last_env_name;
std::string g_last_env_val;
int g_warn_logs = 0;

const litehttpd_abi_info_t *stub_abi_info_ok(void)
{
    return &g_test_info;
}
const litehttpd_abi_info_t *stub_abi_info_null(void)
{
    return nullptr;
}
int stub_legacy_ext(void)
{
    return g_legacy_ret;
}

int stub_set_php_val(const lsi_session_t *, const char *, const char *, int)
{
    return 0;
}
int stub_set_php_flag(const lsi_session_t *, const char *, int, int)
{
    return 0;
}
int stub_get_php_cfg(const lsi_session_t *, const char *, char *, int)
{
    return 0;
}

int stub_set_req_header(const lsi_session_t *, const char *name, int name_len, const char *val,
                        int val_len, int)
{
    g_set_req_header_calls++;
    g_last_req_hdr_name.assign(name, static_cast<size_t>(name_len));
    g_last_req_hdr_val.assign(val ? val : "", static_cast<size_t>(val_len));
    return 0;
}

void stub_set_req_env(const lsi_session_t *, const char *name, unsigned int name_len,
                      const char *val, int val_len)
{
    g_set_req_env_calls++;
    g_last_env_name.assign(name, name_len);
    g_last_env_val.assign(val ? val : "", static_cast<size_t>(val_len));
}

void *stub_parse_rw(const char *, int)
{
    return reinterpret_cast<void *>(0x1);
}
int stub_exec_rw(const lsi_session_t *, void *, const char *, int)
{
    return 0;
}
void stub_free_rw(void *) {}

void stub_vlog(const lsi_session_t *, int level, const char *, va_list, int)
{
    if (level == 4000) /* LSI_LOG_WARN */
        g_warn_logs++;
}

class AbiHandshakeTest : public ::testing::Test {
  protected:
    void SetUp() override
    {
        memset(&api_, 0, sizeof(api_));
        api_.set_req_env = stub_set_req_env;
        api_.vlog = stub_vlog;
        api_.set_php_config_value = stub_set_php_val;
        api_.set_php_config_flag = stub_set_php_flag;
        api_.get_php_config = stub_get_php_cfg;
        api_.set_req_header = stub_set_req_header;
        api_.parse_rewrite_rules = stub_parse_rw;
        api_.exec_rewrite_rules = stub_exec_rw;
        api_.free_rewrite_rules = stub_free_rw;
        g_api = &api_;

        memset(&g_test_info, 0, sizeof(g_test_info));
        g_legacy_ret = 0;
        g_set_req_header_calls = 0;
        g_last_req_hdr_name.clear();
        g_last_req_hdr_val.clear();
        g_set_req_env_calls = 0;
        g_last_env_name.clear();
        g_last_env_val.clear();
        g_warn_logs = 0;

        lsiapi_test_abi_info_fn = nullptr;
        lsiapi_test_legacy_ext_fn = nullptr;
        lsiapi_test_disable_dlsym = 1;
        lsiapi_abi_reset_for_test();
    }

    void TearDown() override
    {
        lsiapi_test_abi_info_fn = nullptr;
        lsiapi_test_legacy_ext_fn = nullptr;
        lsiapi_test_disable_dlsym = 0;
        lsiapi_abi_reset_for_test();
        g_api = nullptr;
    }

    lsi_api_t api_{};
};

TEST_F(AbiHandshakeTest, StockOlsFailsClosed)
{
    EXPECT_EQ(lsiapi_has_custom_extensions(), 0);
    EXPECT_EQ(lsiapi_feature_bitmap(), 0u);
    EXPECT_EQ(lsiapi_has_php_config_extensions(), 0);
    EXPECT_EQ(lsiapi_has_req_header_extensions(), 0);
    EXPECT_EQ(lsiapi_has_rewrite_extensions(), 0);
}

TEST_F(AbiHandshakeTest, ValidFullAbiEnablesAllFeaturesAndRemovesAutoIndexHack)
{
    g_test_info.magic = LITEHTTPD_ABI_MAGIC;
    g_test_info.version = LITEHTTPD_ABI_VERSION_1;
    g_test_info.api_struct_size = static_cast<uint32_t>(sizeof(lsi_api_t));
    g_test_info.feature_bitmap =
        LITEHTTPD_FEAT_PHP_CONFIG | LITEHTTPD_FEAT_REWRITE | LITEHTTPD_FEAT_REQ_HEADER;
    lsiapi_test_abi_info_fn = stub_abi_info_ok;

    EXPECT_EQ(lsiapi_has_custom_extensions(), 1);
    EXPECT_EQ(lsiapi_feature_bitmap(), g_test_info.feature_bitmap);
    EXPECT_EQ(lsiapi_has_php_config_extensions(), 1);
    EXPECT_EQ(lsiapi_has_req_header_extensions(), 1);
    EXPECT_EQ(lsiapi_has_rewrite_extensions(), 1);

    /* set_req_header forwards to both native set_req_header and HTTP_* env */
    int dummy = 0;
    auto *sess = reinterpret_cast<lsi_session_t *>(&dummy);
    EXPECT_EQ(lsi_session_set_req_header(sess, "X-Test", 6, "ok", 2), 0);
    EXPECT_EQ(g_set_req_header_calls, 1);
    EXPECT_EQ(g_last_req_hdr_name, "X-Test");
    EXPECT_EQ(g_last_req_hdr_val, "ok");
    EXPECT_EQ(g_last_env_name, "HTTP_X_TEST");

    /* set_dir_option must NOT repurpose set_req_header("autoindex_off") */
    g_set_req_header_calls = 0;
    EXPECT_EQ(lsi_session_set_dir_option(sess, "Indexes", 0), 0);
    EXPECT_EQ(g_set_req_header_calls, 0);
    EXPECT_EQ(g_last_env_name, "DIR_OPT_Indexes");
    EXPECT_EQ(g_last_env_val, "0");
}

TEST_F(AbiHandshakeTest, PartialPatch0001OnlyRespectsPerFeatureStructSize)
{
    /* Simulates OLS compiled with Patch 0001 ONLY (no Patch 0002 rewrite fields) */
    g_test_info.magic = LITEHTTPD_ABI_MAGIC;
    g_test_info.version = LITEHTTPD_ABI_VERSION_1;
    g_test_info.api_struct_size =
        static_cast<uint32_t>(offsetof(lsi_api_t, set_req_header) + sizeof(api_.set_req_header));
    g_test_info.feature_bitmap =
        LITEHTTPD_FEAT_PHP_CONFIG | LITEHTTPD_FEAT_REQ_HEADER | LITEHTTPD_FEAT_REWRITE;
    lsiapi_test_abi_info_fn = stub_abi_info_ok;

    EXPECT_EQ(lsiapi_has_custom_extensions(), 1);
    EXPECT_EQ(lsiapi_has_php_config_extensions(), 1);
    EXPECT_EQ(lsiapi_has_req_header_extensions(), 1);
    /* Even if REWRITE bit were set, struct size doesn't cover rewrite pointers -> fail closed! */
    EXPECT_EQ(lsiapi_has_rewrite_extensions(), 0);
}

TEST_F(AbiHandshakeTest, BadMagicOrVersionOrNullFailsClosedWithoutLegacyFallback)
{
    g_legacy_ret = 1;
    lsiapi_test_legacy_ext_fn = stub_legacy_ext;

    /* Bad magic */
    g_test_info.magic = 0xDEADBEEFu;
    g_test_info.version = LITEHTTPD_ABI_VERSION_1;
    g_test_info.api_struct_size = static_cast<uint32_t>(sizeof(lsi_api_t));
    g_test_info.feature_bitmap = LITEHTTPD_FEAT_PHP_CONFIG;
    lsiapi_test_abi_info_fn = stub_abi_info_ok;
    EXPECT_EQ(lsiapi_has_custom_extensions(), 0);
    EXPECT_EQ(lsiapi_has_php_config_extensions(), 0);

    /* Undersized base struct */
    lsiapi_abi_reset_for_test();
    g_test_info.magic = LITEHTTPD_ABI_MAGIC;
    g_test_info.api_struct_size = 16;
    EXPECT_EQ(lsiapi_has_custom_extensions(), 0);

    /* NULL info pointer */
    lsiapi_abi_reset_for_test();
    lsiapi_test_abi_info_fn = stub_abi_info_null;
    EXPECT_EQ(lsiapi_has_custom_extensions(), 0);
}

TEST_F(AbiHandshakeTest, LegacyFallbackWorksWhenPrimarySymbolAbsent)
{
    g_legacy_ret = 1;
    lsiapi_test_abi_info_fn = nullptr;
    lsiapi_test_legacy_ext_fn = stub_legacy_ext;

    EXPECT_EQ(lsiapi_has_custom_extensions(), 1);
    EXPECT_EQ(g_warn_logs, 1);
    EXPECT_EQ(lsiapi_has_php_config_extensions(), 1);
    /* Legacy marker comes from Patch 0001 alone: MUST NOT read Patch 0002
     * rewrite fields or unimplemented set_req_header! */
    EXPECT_EQ(lsiapi_has_rewrite_extensions(), 0);
    EXPECT_EQ(lsiapi_has_req_header_extensions(), 0);
}

} // namespace
