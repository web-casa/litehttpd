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
#include <vector>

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
int g_last_req_hdr_op = -1;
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
                        int val_len, int op)
{
    g_set_req_header_calls++;
    g_last_req_hdr_op = op;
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
        g_last_req_hdr_op = -1;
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

    /* Without LITEHTTPD_FEAT_REQ_HEADER_DELETE, can_strip_raw_req_headers() must be 0
     * and remove_req_header must fall back to LSI_HEADEROP_SET("", 0) + HTTP_* = "". */
    EXPECT_EQ(lsi_session_can_strip_raw_req_headers(), 0);
    g_set_req_header_calls = 0;
    g_set_req_env_calls = 0;
    EXPECT_EQ(lsi_session_remove_req_header(sess, "X-Secret-Drop", 13), 0);
    EXPECT_EQ(g_set_req_header_calls, 1);
    EXPECT_EQ(g_last_req_hdr_op, LSI_HEADEROP_SET);
    EXPECT_EQ(g_last_req_hdr_name, "X-Secret-Drop");
    EXPECT_EQ(g_last_req_hdr_val, "");
    EXPECT_EQ(g_set_req_env_calls, 1);
    EXPECT_EQ(g_last_env_name, "HTTP_X_SECRET_DROP");
    EXPECT_EQ(g_last_env_val, "");

    /* With LITEHTTPD_FEAT_REQ_HEADER_DELETE, can_strip_raw_req_headers() returns 1
     * and remove_req_header must pass LSI_HEADEROP_DELETE without re-creating HTTP_*. */
    lsiapi_abi_reset_for_test();
    g_test_info.feature_bitmap |= LITEHTTPD_FEAT_REQ_HEADER_DELETE;
    EXPECT_EQ(lsi_session_can_strip_raw_req_headers(), 1);
    g_set_req_header_calls = 0;
    g_set_req_env_calls = 0;
    EXPECT_EQ(lsi_session_remove_req_header(sess, "X-LiteHTTPD-EdgeAuth-Key", 24), 0);
    EXPECT_EQ(g_set_req_header_calls, 1);
    EXPECT_EQ(g_last_req_hdr_op, LSI_HEADEROP_DELETE);
    EXPECT_EQ(g_last_req_hdr_name, "X-LiteHTTPD-EdgeAuth-Key");
    EXPECT_EQ(g_set_req_env_calls, 0);
}

TEST_F(AbiHandshakeTest, StockOlsRemoveReqHeaderOverwritesHttpEnvToEmpty)
{
    /* Stock OLS (no custom extensions) cannot drop raw headers via "!HTTP_*";
     * overwriting HTTP_<NAME> with "" neutralizes the client-supplied value. */
    EXPECT_EQ(lsiapi_has_req_header_extensions(), 0);
    EXPECT_EQ(lsi_session_can_strip_raw_req_headers(), 0);

    int dummy = 0;
    auto *sess = reinterpret_cast<lsi_session_t *>(&dummy);
    EXPECT_EQ(lsi_session_remove_req_header(sess, "X-Secret-Drop", 13), 0);
    EXPECT_EQ(g_set_req_header_calls, 0);
    EXPECT_EQ(g_set_req_env_calls, 1);
    EXPECT_EQ(g_last_env_name, "HTTP_X_SECRET_DROP");
    EXPECT_EQ(g_last_env_val, "");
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

/* ---- Direct production lsi_session_get_org_uri tests ---- */

std::string g_stub_the_request;
std::string g_stub_raw_hdrs;
int g_stub_raw_total_override = -1;
int g_stub_req_uri_env_calls = 0;
int g_stub_org_uri_calls = 0;

int stub_raw_headers_len(const lsi_session_t *)
{
    if (g_stub_raw_total_override >= 0)
        return g_stub_raw_total_override;
    return static_cast<int>(g_stub_raw_hdrs.size());
}

int stub_raw_headers_get(const lsi_session_t *, char *buf, int maxlen)
{
    if (maxlen <= 1)
        return 0;
    size_t cap = static_cast<size_t>(maxlen - 1);
    size_t n = g_stub_raw_hdrs.size() < cap ? g_stub_raw_hdrs.size() : cap;
    std::memcpy(buf, g_stub_raw_hdrs.data(), n);
    buf[n] = '\0';
    return static_cast<int>(n);
}

int stub_get_req_env_ols(const lsi_session_t *, const char *name, unsigned int name_len, char *val,
                         int maxValLen)
{
    if (name_len == 11 && std::strncmp(name, "THE_REQUEST", 11) == 0) {
        if (g_stub_the_request.empty())
            return 0;
        /* Simulate OLS 1.9.5 get_req_var_by_id clamping to maxValLen - 1 */
        size_t n = g_stub_the_request.size();
        if (static_cast<int>(n) >= maxValLen)
            n = static_cast<size_t>(maxValLen - 1);
        std::memcpy(val, g_stub_the_request.data(), n);
        val[n] = '\0';
        return static_cast<int>(n);
    }
    if (name_len == 11 && std::strncmp(name, "REQUEST_URI", 11) == 0)
        g_stub_req_uri_env_calls++;
    const char *p = "/poison-from-request-uri";
    size_t n = std::strlen(p);
    if (static_cast<int>(n) >= maxValLen)
        n = static_cast<size_t>(maxValLen - 1);
    std::memcpy(val, p, n);
    val[n] = '\0';
    return static_cast<int>(n);
}

int stub_get_req_org_uri_poison(const lsi_session_t *, char *buf, int buf_size)
{
    g_stub_org_uri_calls++;
    const char *p = "/poison-from-org-uri";
    size_t n = std::strlen(p);
    if (static_cast<int>(n) >= buf_size)
        n = static_cast<size_t>(buf_size - 1);
    std::memcpy(buf, p, n);
    buf[n] = '\0';
    return static_cast<int>(n);
}

int g_stub_hdr_count_reported = 0;
int g_stub_hdr_actual = 0;

int stub_req_headers_count(const lsi_session_t *)
{
    return g_stub_hdr_count_reported;
}

int stub_req_headers_get(const lsi_session_t *, struct iovec *k, struct iovec *v, int max_cnt)
{
    static const char *kname = "X-Test";
    static const char *kval = "1";
    int n = g_stub_hdr_actual < max_cnt ? g_stub_hdr_actual : max_cnt;
    for (int i = 0; i < n; i++) {
        k[i].iov_base = const_cast<char *>(kname);
        k[i].iov_len = 6;
        v[i].iov_base = const_cast<char *>(kval);
        v[i].iov_len = 1;
    }
    return n;
}

TEST_F(AbiHandshakeTest, OrgUriAndHeadersAllEnforceAuthoritativeCompleteness)
{
    int dummy = 0;
    auto *sess = reinterpret_cast<lsi_session_t *>(&dummy);
    api_.get_req_raw_headers_length = stub_raw_headers_len;
    api_.get_req_raw_headers = stub_raw_headers_get;
    api_.get_req_env = stub_get_req_env_ols;
    api_.get_req_org_uri = stub_get_req_org_uri_poison;
    g_stub_the_request.clear();
    g_stub_raw_total_override = -1;
    g_stub_req_uri_env_calls = 0;
    g_stub_org_uri_calls = 0;

    char buf[64];

    /* 1a. Primary THE_REQUEST path preserves /p vs /p? vs /p?op=delete and detects clamping */
    g_stub_the_request = "GET /p? HTTP/1.1";
    ASSERT_EQ(lsi_session_get_org_uri(sess, buf, sizeof(buf)), 3);
    EXPECT_STREQ(buf, "/p?");

    g_stub_the_request = "GET /" + std::string(400, 'z') + " HTTP/1.1";
    EXPECT_EQ(lsi_session_get_org_uri(sess, buf, sizeof(buf)), -2);
    g_stub_the_request.clear();

    /* 1b. Raw header fallback handles OLS HEADER_BUF_PAD (4 NUL bytes) + leading CRLFs */
    g_stub_raw_hdrs = std::string("\0\0\0\0\r\nGET /p HTTP/1.1\r\nHost: example.com\r\n\r\n", 43);
    ASSERT_EQ(lsi_session_get_org_uri(sess, buf, sizeof(buf)), 2);
    EXPECT_STREQ(buf, "/p");

    g_stub_raw_hdrs = std::string("\0\0\0\0GET /p? HTTP/1.1\r\nHost: example.com\r\n\r\n", 42);
    ASSERT_EQ(lsi_session_get_org_uri(sess, buf, sizeof(buf)), 3);
    EXPECT_STREQ(buf, "/p?");

    g_stub_raw_hdrs = "GET /p?op=delete&x=1 HTTP/1.1\r\nHost: example.com\r\n\r\n";
    ASSERT_EQ(lsi_session_get_org_uri(sess, buf, sizeof(buf)), 16);
    EXPECT_STREQ(buf, "/p?op=delete&x=1");

    /* 2. Target >= buf_size returns -2 (truncation) */
    g_stub_raw_hdrs = "GET /" + std::string(70, 'a') + " HTTP/1.1\r\nHost: example.com\r\n\r\n";
    EXPECT_EQ(lsi_session_get_org_uri(sess, buf, sizeof(buf)), -2);

    /* 3. Request line exceeding 32 KiB without '\n' returns -2 */
    g_stub_raw_hdrs = "GET /" + std::string(33000, 'b');
    g_stub_raw_total_override = 40000;
    EXPECT_EQ(lsi_session_get_org_uri(sess, buf, sizeof(buf)), -2);
    g_stub_raw_total_override = -1;

    /* 4. Malformed request line or missing raw_headers fails closed (-1) and NEVER
     *    falls back to get_req_env("REQUEST_URI") or get_req_org_uri()! */
    g_stub_raw_hdrs = "MALFORMED_LINE_WITHOUT_HTTP_VERSION\r\n";
    EXPECT_EQ(lsi_session_get_org_uri(sess, buf, sizeof(buf)), -1);
    api_.get_req_raw_headers = nullptr;
    EXPECT_EQ(lsi_session_get_org_uri(sess, buf, sizeof(buf)), -1);
    EXPECT_EQ(g_stub_req_uri_env_calls, 0);
    EXPECT_EQ(g_stub_org_uri_calls, 0);

    /* 5. lsi_session_get_req_headers_all catches OLS Transfer-Encoding off-by-one:
     *    get_req_headers_count reports 256 while get_req_headers actually has 257! */
    api_.get_req_headers_count = stub_req_headers_count;
    api_.get_req_headers = stub_req_headers_get;
    struct iovec k[256], v[256];
    g_stub_hdr_count_reported = 256;
    g_stub_hdr_actual = 256;
    EXPECT_EQ(lsi_session_get_req_headers_all(sess, k, v, 256), 256);

    g_stub_hdr_count_reported = 256; /* undercounted Transfer-Encoding! */
    g_stub_hdr_actual = 257;
    EXPECT_EQ(lsi_session_get_req_headers_all(sess, k, v, 256), -2);
}

static std::string g_stub_mapped_path;
static std::string g_stub_mapped_ctx_uri;
static std::string g_stub_mime;

static int stub_get_file_path_by_uri(const lsi_session_t *, const char *, int, char *out, int cap)
{
    if (g_stub_mapped_path.empty() || static_cast<int>(g_stub_mapped_path.size()) >= cap)
        return -1;
    memcpy(out, g_stub_mapped_path.c_str(), g_stub_mapped_path.size() + 1);
    return static_cast<int>(g_stub_mapped_path.size());
}

static const char *stub_get_mapped_context_uri(const lsi_session_t *, int *len)
{
    if (len)
        *len = static_cast<int>(g_stub_mapped_ctx_uri.size());
    return g_stub_mapped_ctx_uri.empty() ? nullptr : g_stub_mapped_ctx_uri.c_str();
}

static const char *stub_get_mime_by_suffix(const lsi_session_t *, const char *suffix)
{
    (void)suffix;
    return g_stub_mime.empty() ? nullptr : g_stub_mime.c_str();
}

TEST_F(AbiHandshakeTest, ProductionShimContextPathScriptSuffixAndEnvPresence)
{
    int dummy = 0;
    auto *sess = reinterpret_cast<lsi_session_t *>(&dummy);

    api_.get_file_path_by_uri = stub_get_file_path_by_uri;
    api_.get_mapped_context_uri = stub_get_mapped_context_uri;
    api_.get_mime_type_by_suffix = stub_get_mime_by_suffix;
    api_.set_req_env = [](const lsi_session_t *, const char *k, unsigned int kl, const char *v,
                          int vl) {
        g_set_req_env_calls++;
        if (kl > 1 && k[0] == '!') {
            if (std::string(k + 1, kl - 1) == g_last_env_name) {
                g_last_env_name.clear();
                g_last_env_val.clear();
            }
            return;
        }
        g_last_env_name.assign(k, kl);
        g_last_env_val.assign(v ? v : "1", static_cast<size_t>(v ? (vl > 0 ? vl : 0) : 1));
    };
    api_.get_req_env = [](const lsi_session_t *, const char *k, unsigned int kl, char *buf,
                          int cap) -> int {
        std::string key_s(k, kl);
        const char *src = nullptr;
        size_t slen = 0;
        if (key_s == g_last_env_name && !g_last_env_val.empty()) {
            src = g_last_env_val.data();
            slen = g_last_env_val.size();
        } else {
            /* Mirror OLS get_req_env() process getenv() fallback (lsiapilib.cpp:1364) */
            const char *pe = getenv(key_s.c_str());
            if (pe && pe[0]) {
                src = pe;
                slen = strlen(pe);
            }
        }
        if (!src || slen == 0)
            return 0;
        int n = static_cast<int>(slen);
        if (n >= cap)
            n = cap - 1;
        memcpy(buf, src, static_cast<size_t>(n));
        buf[n] = '\0';
        return n;
    };

    char path_buf[128];
    g_stub_mapped_ctx_uri = "/";
    g_stub_mapped_path = "/srv/alias/dir/";
    EXPECT_EQ(
        lsi_session_get_file_path_by_uri(sess, "/remote.php/dir/", 16, path_buf, sizeof(path_buf)),
        15);
    EXPECT_STREQ(path_buf, "/srv/alias/dir/");

    g_stub_mapped_ctx_uri = "^/remote\\.php/.*";
    EXPECT_EQ(
        lsi_session_get_file_path_by_uri(sess, "/remote.php/dir/", 16, path_buf, sizeof(path_buf)),
        -2);
    g_stub_mapped_ctx_uri.clear();

    g_stub_mime = "application/x-httpd-php";
    EXPECT_EQ(lsi_session_suffix_is_script(sess, "php"), 1);
    g_stub_mime = "application/x-httpd-php-source";
    EXPECT_EQ(lsi_session_suffix_is_script(sess, "php"), 0);
    g_stub_mime = "text/plain";
    EXPECT_EQ(lsi_session_suffix_is_script(sess, "php"), 0);
    g_stub_mime.clear();
    EXPECT_EQ(lsi_session_suffix_is_script(sess, "php"), 0);

    /* Setting non-empty "1" (used by bare `SetEnv FLAG`) survives OLS get_req_env() ret > 0 */
    g_set_req_env_calls = 0;
    EXPECT_EQ(lsi_session_set_env(sess, "FLAG", 4, "1", 1), 0);
    int vlen = 0;
    const char *got = lsi_session_get_env(sess, "FLAG", 4, &vlen);
    ASSERT_NE(got, nullptr);
    EXPECT_STREQ(got, "1");
    EXPECT_EQ(vlen, 1);

    /* Unsetting `!FLAG` verifies removal via get_req_env(), including when an inherited
     * OS process env var (e.g. LANG) causes OLS get_req_env() to fall back to getenv() */
    EXPECT_EQ(lsi_session_set_env(sess, "!FLAG", 5, "", 0), 0);
    EXPECT_EQ(lsi_session_get_env(sess, "FLAG", 4, &vlen), nullptr);

    ASSERT_EQ(setenv("LHT_TEST_OS_ENV", "inherited_val", 1), 0);
    EXPECT_EQ(lsi_session_set_env(sess, "!LHT_TEST_OS_ENV", 16, "", 0), 0);
    EXPECT_EQ(lsi_session_set_env(sess, "LHT_TEST_OS_ENV", 15, "", 0), 0);

    /* Exact 4094-byte ceiling succeeds; >=4095 (OLS clamp sentinel) fails closed (-1) */
    std::string val_4094(4094, 'x');
    EXPECT_EQ(lsi_session_set_env(sess, "BIG", 3, val_4094.c_str(), 4094), 0);
    const char *got_big = lsi_session_get_env(sess, "BIG", 3, &vlen);
    ASSERT_NE(got_big, nullptr);
    EXPECT_EQ(vlen, 4094);
    std::string val_4095(4095, 'y');
    EXPECT_EQ(lsi_session_set_env(sess, "BIG", 3, val_4095.c_str(), 4095), -1);

    /* Silent production set_req_env write/unset failure returns -1 for fail-closed handling */
    api_.set_req_env = [](const lsi_session_t *, const char *, unsigned int, const char *, int) {};
    EXPECT_EQ(lsi_session_set_env(sess, "DENY", 4, "1", 1), -1);
    g_last_env_name = "LHT_TEST_OS_ENV";
    g_last_env_val = "stuck_request_override";
    EXPECT_EQ(lsi_session_set_env(sess, "!LHT_TEST_OS_ENV", 16, "", 0), -1);
    unsetenv("LHT_TEST_OS_ENV");
    g_last_env_name = "STUCK";
    g_last_env_val = "1";
    EXPECT_EQ(lsi_session_set_env(sess, "!STUCK", 6, "", 0), -1);
}

static std::vector<std::string> g_stub_resp_hdr_vals;
static int g_stub_resp_hdr_err = 0;

static int stub_get_resp_headers_count(const lsi_session_t *)
{
    return static_cast<int>(g_stub_resp_hdr_vals.size());
}

static int stub_get_resp_header(const lsi_session_t *, unsigned int, const char *, int,
                                struct iovec *iov, int max_cnt)
{
    if (g_stub_resp_hdr_err)
        return -1;
    int n = static_cast<int>(g_stub_resp_hdr_vals.size());
    if (n > max_cnt)
        n = max_cnt;
    for (int i = 0; i < n; ++i) {
        iov[i].iov_base = const_cast<char *>(g_stub_resp_hdr_vals[static_cast<size_t>(i)].data());
        iov[i].iov_len = g_stub_resp_hdr_vals[static_cast<size_t>(i)].size();
    }
    return n;
}

TEST_F(AbiHandshakeTest, RespHeaderByNameJoinsBeyond32IovecsAnd4KiBWithoutTruncation)
{
    int dummy = 0;
    auto *sess = reinterpret_cast<lsi_session_t *>(&dummy);
    api_.get_resp_headers_count = stub_get_resp_headers_count;
    api_.get_resp_header = stub_get_resp_header;

    g_stub_resp_hdr_err = 0;
    g_stub_resp_hdr_vals.clear();
    for (int i = 0; i < 39; ++i) {
        g_stub_resp_hdr_vals.push_back("tok" + std::to_string(i) + "=" + std::string(130, 'x'));
    }
    g_stub_resp_hdr_vals.push_back("private, no-store");

    int out_len = 0;
    const char *joined = lsi_session_get_resp_header_by_name(sess, "Cache-Control", 13, &out_len);
    ASSERT_NE(joined, nullptr);
    EXPECT_GT(out_len, 5000);
    std::string js(joined, static_cast<size_t>(out_len));
    EXPECT_NE(js.find("tok0="), std::string::npos);
    EXPECT_NE(js.find("private, no-store"), std::string::npos);

    /* Backend error signals *val_len = -1 (distinct from absent header *val_len = 0) */
    g_stub_resp_hdr_err = 1;
    out_len = 0;
    EXPECT_EQ(lsi_session_get_resp_header_by_name(sess, "Cache-Control", 13, &out_len), nullptr);
    EXPECT_EQ(out_len, -1);

    g_stub_resp_hdr_err = 0;
    g_stub_resp_hdr_vals.clear();
    out_len = -99;
    EXPECT_EQ(lsi_session_get_resp_header_by_name(sess, "Cache-Control", 13, &out_len), nullptr);
    EXPECT_EQ(out_len, 0);

    /* Exceeding 16,384 header occurrences fails closed (*val_len = -1) without truncation */
    g_stub_resp_hdr_vals.assign(16385, "a=1");
    out_len = 0;
    EXPECT_EQ(lsi_session_get_resp_header_by_name(sess, "Cache-Control", 13, &out_len), nullptr);
    EXPECT_EQ(out_len, -1);
    g_stub_resp_hdr_vals.clear();

    /* lsi_session_set_php_ini propagates BOTH native setter errors AND silent set_req_env drops */
    g_test_info.magic = LITEHTTPD_ABI_MAGIC;
    g_test_info.version = LITEHTTPD_ABI_VERSION_1;
    g_test_info.api_struct_size = static_cast<uint32_t>(sizeof(lsi_api_t));
    g_test_info.feature_bitmap = LITEHTTPD_FEAT_PHP_CONFIG;
    lsiapi_test_abi_info_fn = stub_abi_info_ok;
    lsiapi_abi_reset_for_test();
    api_.set_php_config_value = [](const lsi_session_t *, const char *, const char *, int) {
        return -1;
    };
    api_.set_req_env = [](const lsi_session_t *, const char *k, unsigned int kl, const char *v,
                          int vl) {
        g_last_env_name.assign(k, kl);
        g_last_env_val.assign(v ? v : "", static_cast<size_t>(vl > 0 ? vl : 0));
    };
    api_.get_req_env = [](const lsi_session_t *, const char *k, unsigned int kl, char *buf,
                          int cap) -> int {
        if (std::string(k, kl) == g_last_env_name && !g_last_env_val.empty()) {
            int n = static_cast<int>(g_last_env_val.size());
            if (n >= cap)
                n = cap - 1;
            memcpy(buf, g_last_env_val.data(), static_cast<size_t>(n));
            buf[n] = '\0';
            return n;
        }
        return 0;
    };
    EXPECT_EQ(lsi_session_set_php_ini(sess, "auto_prepend_file", "/var/www/waf.php", 0), -1);

    api_.set_php_config_value = [](const lsi_session_t *, const char *, const char *, int) {
        return 0;
    };
    static int g_last_flag_val = -1;
    api_.set_php_config_flag = [](const lsi_session_t *, const char *, int fv, int) {
        g_last_flag_val = fv;
        return 0;
    };
    g_last_env_name.clear();
    g_last_env_val.clear();
    EXPECT_EQ(lsi_session_set_php_ini(sess, "auto_prepend_file", "/var/www/waf.php", 0), 0);

    /* Case-insensitive php_flag spellings (`TRUE`, `YES`, `FALSE`, `NO`) stay consistent */
    g_last_env_name.clear();
    g_last_env_val.clear();
    g_last_flag_val = -1;
    EXPECT_EQ(lsi_session_set_php_ini(sess, "session.cookie_httponly", "TRUE", PHP_INI_TYPE_FLAG),
              0);
    EXPECT_EQ(g_last_flag_val, 1);
    EXPECT_EQ(g_last_env_val, "session.cookie_httponly=1");

    g_last_env_name.clear();
    g_last_env_val.clear();
    g_last_flag_val = -1;
    EXPECT_EQ(lsi_session_set_php_ini(sess, "session.cookie_httponly", "YES", PHP_INI_TYPE_FLAG),
              0);
    EXPECT_EQ(g_last_flag_val, 1);
    EXPECT_EQ(g_last_env_val, "session.cookie_httponly=1");

    g_last_env_name.clear();
    g_last_env_val.clear();
    g_last_flag_val = -1;
    EXPECT_EQ(lsi_session_set_php_ini(sess, "display_errors", "FALSE", PHP_INI_TYPE_FLAG), 0);
    EXPECT_EQ(g_last_flag_val, 0);
    EXPECT_EQ(g_last_env_val, "display_errors=0");

    /* Silent env drop fails closed (-1) */
    api_.set_req_env = [](const lsi_session_t *, const char *, unsigned int, const char *, int) {};
    g_last_env_name.clear();
    g_last_env_val.clear();
    EXPECT_EQ(lsi_session_set_php_ini(sess, "auto_prepend_file", "/var/www/waf.php", 0), -1);
}

TEST_F(AbiHandshakeTest, NullVhostSkipsVhostDependentReqVarCalls)
{
    int dummy = 0;
    auto *sess = reinterpret_cast<lsi_session_t *>(&dummy);

    static int g_var_by_id_calls = 0;
    static int g_file_path_calls = 0;
    static int g_mapped_ctx_calls = 0;
    g_var_by_id_calls = 0;
    g_file_path_calls = 0;
    g_mapped_ctx_calls = 0;

    auto *orig_get_req_vhost = api_.get_req_vhost;
    auto *orig_get_req_var_by_id = api_.get_req_var_by_id;
    auto *orig_get_file_path_by_uri = api_.get_file_path_by_uri;
    auto *orig_get_mapped_context_uri = api_.get_mapped_context_uri;

    api_.get_req_vhost = [](const lsi_session_t *) -> const void * { return nullptr; };
    api_.get_req_var_by_id = [](const lsi_session_t *, int, char *buf, int cap) -> int {
        g_var_by_id_calls++;
        if (buf && cap > 0)
            buf[0] = '\0';
        return 0;
    };
    api_.get_file_path_by_uri = [](const lsi_session_t *, const char *, int, char *, int) -> int {
        g_file_path_calls++;
        return 0;
    };
    api_.get_mapped_context_uri = [](const lsi_session_t *, int *len) -> const char * {
        g_mapped_ctx_calls++;
        if (len)
            *len = 0;
        return nullptr;
    };

    int dr_len = -1;
    EXPECT_EQ(lsi_session_get_doc_root(sess, &dr_len), nullptr);
    EXPECT_EQ(dr_len, 0);
    EXPECT_EQ(g_var_by_id_calls, 0);

    char sf_buf[64];
    sf_buf[0] = 'x';
    EXPECT_EQ(lsi_session_get_script_filename(sess, sf_buf, sizeof(sf_buf)), -1);
    EXPECT_EQ(sf_buf[0], '\0');
    EXPECT_EQ(g_var_by_id_calls, 0);

    char path_buf[64];
    EXPECT_EQ(lsi_session_get_file_path_by_uri(sess, "/index.php", 10, path_buf, sizeof(path_buf)),
              -1);
    EXPECT_EQ(g_file_path_calls, 0);
    EXPECT_EQ(g_mapped_ctx_calls, 0);

    /* Non-NULL vhost continues to call get_req_var_by_id normally. */
    api_.get_req_vhost = [](const lsi_session_t *) -> const void * {
        static const int kDummyVhost = 1;
        return &kDummyVhost;
    };
    api_.get_req_var_by_id = [](const lsi_session_t *, int var_id, char *buf, int cap) -> int {
        g_var_by_id_calls++;
        const char *val = (var_id == LSI_VAR_DOC_ROOT) ? "/var/www/html" : "/var/www/html/a.php";
        int n = static_cast<int>(std::strlen(val));
        if (n >= cap)
            n = cap - 1;
        std::memcpy(buf, val, static_cast<size_t>(n));
        buf[n] = '\0';
        return n;
    };
    dr_len = 0;
    const char *dr = lsi_session_get_doc_root(sess, &dr_len);
    ASSERT_NE(dr, nullptr);
    EXPECT_STREQ(dr, "/var/www/html");
    EXPECT_EQ(dr_len, 13);
    EXPECT_EQ(g_var_by_id_calls, 1);

    EXPECT_EQ(lsi_session_get_script_filename(sess, sf_buf, sizeof(sf_buf)), 19);
    EXPECT_STREQ(sf_buf, "/var/www/html/a.php");
    EXPECT_EQ(g_var_by_id_calls, 2);

    api_.get_req_vhost = orig_get_req_vhost;
    api_.get_req_var_by_id = orig_get_req_var_by_id;
    api_.get_file_path_by_uri = orig_get_file_path_by_uri;
    api_.get_mapped_context_uri = orig_get_mapped_context_uri;
}

TEST_F(AbiHandshakeTest, RespHeaderAddAndAppendMatchOlsInternalHeaderOps)
{
    static int last_op = -1;
    static std::string last_name;
    static std::string last_val;
    last_op = -1;
    last_name.clear();
    last_val.clear();

    api_.set_resp_header = [](const lsi_session_t *, unsigned int, const char *name, int name_len,
                              const char *val, int val_len, int op) -> int {
        last_op = op;
        last_name.assign(name ? name : "", name ? static_cast<size_t>(name_len) : 0u);
        last_val.assign(val ? val : "", val ? static_cast<size_t>(val_len) : 0u);
        return 0;
    };
    api_.get_resp_header = [](const lsi_session_t *, unsigned int, const char *, int,
                              struct iovec *iov, int max_iov) -> int {
        static char c1[] = "a=1";
        static char c2[] = "b=2";
        if (max_iov >= 2) {
            iov[0].iov_base = c1;
            iov[0].iov_len = 3;
            iov[1].iov_base = c2;
            iov[1].iov_len = 3;
        }
        return 2;
    };

    int dummy = 0;
    auto *sess = reinterpret_cast<lsi_session_t *>(&dummy);

    /* OLS HttpRespHeaders::add() uses LSI_HEADER_ADD=0 (separate line), NOT LSI_HEADEROP_ADD=3
     * (which OLS treats as LSI_HEADER_MERGE and collapses Set-Cookie with commas). */
    EXPECT_EQ(lsi_session_add_resp_header(sess, "Set-Cookie", 10, "a=1", 3), 0);
    EXPECT_EQ(last_op, 0);
    EXPECT_EQ(last_name, "Set-Cookie");
    EXPECT_EQ(last_val, "a=1");

    /* OLS HttpRespHeaders::add() uses LSI_HEADER_APPEND=2 (comma append), NOT LSI_HEADEROP_APPEND=1
     * (which OLS treats as LSI_HEADER_SET and overwrites the existing value). */
    EXPECT_EQ(lsi_session_append_resp_header(sess, "Link", 4, "</a>; rel=preload", 17), 0);
    EXPECT_EQ(last_op, 2);
    EXPECT_EQ(last_name, "Link");
    EXPECT_EQ(last_val, "</a>; rel=preload");

    struct iovec lines[4];
    int n = lsi_session_get_resp_header_lines(sess, "Set-Cookie", 10, lines, 4);
    ASSERT_EQ(n, 2);
    EXPECT_EQ(std::string(static_cast<const char *>(lines[0].iov_base), lines[0].iov_len), "a=1");
    EXPECT_EQ(std::string(static_cast<const char *>(lines[1].iov_base), lines[1].iov_len), "b=2");
}

} // namespace
