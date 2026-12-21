/**
 * test_track_b_security.cpp — Unit & integration tests for Track B security fixes:
 *   C-1 (EdgeAuth spoofed raw header stripping + fail-closed 403)
 *   C-2 (LITEHTTPD_* env var blacklist)
 *   C-3 (AltchaIf parse-error / false falls back to builtin PoW, never BC_PASS)
 *   C-4 (EsiRequireResponseHeader, EsiIncludeAllowPrefix, signed ESI subreq IP guard,
 *        Linux readlink fail-closed)
 *   C-5 (Unified trusted client IP, PROXY_REMOTE_ADDR, multi-hop XFF across headers,
 *        merged TrustedProxy directives, ACL fail-closed on missing/invalid IP)
 *   C-6 (Keyed SipHash-2-4 SHM bucket hash with shared persistent native seed)
 *   M-1 (edge_auth_cache_lock preserved in send_resp_header fast-skip & empty paths)
 *   M-2 (BotChallenge UA regex matches past 511 bytes up to HTRE_SUBJECT_MAX)
 *   M-3 (Percent-decoding in wp-login preset & BruteForceProtectPath)
 *   M-4 (BotChallengeIf syntax error fails closed)
 *   M-5 (on_uri_map HTTP 414 on oversized URI; php_admin_* checked fail-closed)
 *   M-6 (auth_open_confined_secret_file rejects broad /usr/local/lsws/conf/vhosts)
 *   M-18 (rws_append 64 KiB cap fails closed)
 *   M-19 (Missing doc_root uses constant sentinel hash instead of Host header)
 *   M-20 (Redirect/RedirectMatch/RewriteRule [R] reject \t and C0/DEL control chars)
 */
#include <gtest/gtest.h>
#include "mock_lsiapi.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

extern "C" {
#include "htaccess_botcrypto.h"
#include "htaccess_client_ip.h"
#include "htaccess_directive.h"
#include "htaccess_esi.h"
#include "htaccess_exec_acl.h"
#include "htaccess_exec_auth.h"
#include "htaccess_exec_botchallenge.h"
#include "htaccess_exec_brute_force.h"
#include "htaccess_exec_edge_auth.h"
#include "htaccess_exec_env.h"
#include "htaccess_exec_ratelimit.h"
#include "htaccess_exec_redirect.h"
#include "htaccess_exec_require.h"
#include "htaccess_parser.h"
#include "htaccess_printer.h"
#include "htaccess_req_ctx.h"
#include "htaccess_rewrite_native.h"
#include "htaccess_shm.h"
#include "ols_native_api.h"

extern lsi_module_t MNAME;
int mod_htaccess_cleanup(lsi_module_t *module);
int on_recv_resp_body_esi_hook(lsi_param_t *param);
}

namespace fs = std::filesystem;

namespace {

static std::string g_esi_capture;
static int capture_stream_write(lsi_param_t *, const char *buf, int len)
{
    if (buf && len > 0)
        g_esi_capture.append(buf, static_cast<size_t>(len));
    return len;
}

extern "C" {
typedef int (*ht_stream_write_fn_t)(lsi_param_t *, const char *, int);
extern ht_stream_write_fn_t ht_stream_write_test_fn;
}

std::string hex_encode_tb(const uint8_t *data, size_t len)
{
    static const char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(len * 2);
    for (size_t i = 0; i < len; i++) {
        out.push_back(kHex[(data[i] >> 4) & 0xf]);
        out.push_back(kHex[data[i] & 0xf]);
    }
    return out;
}

std::string sha256_hex_tb(const std::string &s)
{
    uint8_t digest[32];
    bc_sha256(reinterpret_cast<const uint8_t *>(s.data()), s.size(), digest);
    return hex_encode_tb(digest, 32);
}

std::string sign_esi_ip(const std::string &ip, const std::string &host, const std::string &path,
                        const std::string &qs, int64_t ts)
{
    uint8_t key[32];
    EXPECT_EQ(shm_get_esi_hmac_key(key), 0);
    std::string host_norm = host;
    for (char &c : host_norm) {
        if (c >= 'A' && c <= 'Z')
            c = static_cast<char>(c - 'A' + 'a');
    }
    std::string msg = "esi-subreq-v2\n" + ip + "\n" + std::to_string(ts) + "\n" + host_norm + "\n" +
                      path + "\n" + qs;
    uint8_t mac[32];
    bc_hmac_sha256(key, sizeof(key), reinterpret_cast<const uint8_t *>(msg.data()), msg.size(),
                   mac);
    return hex_encode_tb(mac, 32);
}

class TrackBSecurityTest : public ::testing::Test {
  protected:
    void SetUp() override
    {
        char tmpl[] = "/tmp/lht_trackb_XXXXXX";
        char *dir = mkdtemp(tmpl);
        ASSERT_NE(dir, nullptr);
        tmp_dir_ = dir;
        doc_root_ = tmp_dir_ + "/www";
        fs::create_directories(doc_root_);
        mock_set_can_strip_raw_req_headers(1);
        mock_set_remove_req_header_noop(0);
        shm_clear_hash_seed_override_for_test();
        ASSERT_EQ(shm_init(nullptr, 128), 0);
        MNAME.init_pf(&MNAME);
        for (int i = 0; MNAME.serverhook && MNAME.serverhook[i].cb != nullptr; i++) {
            int idx = MNAME.serverhook[i].index;
            if (idx == LSI_HKPT_URI_MAP && MNAME.serverhook[i].priority < 0)
                early_cb_ = MNAME.serverhook[i].cb;
            else if (idx == LSI_HKPT_URI_MAP)
                uri_cb_ = MNAME.serverhook[i].cb;
            else if (idx == LSI_HKPT_SEND_RESP_HEADER)
                send_resp_cb_ = MNAME.serverhook[i].cb;
        }
        g_esi_capture.clear();
        ht_stream_write_test_fn = capture_stream_write;
    }

    void TearDown() override
    {
        ht_stream_write_test_fn = nullptr;
        mock_set_can_strip_raw_req_headers(1);
        mock_set_remove_req_header_noop(0);
        shm_clear_hash_seed_override_for_test();
        unsetenv("PROXY_REMOTE_ADDR");
        ols_native_api_set_for_test(nullptr);
        mod_htaccess_cleanup(&MNAME);
        shm_destroy();
        if (!tmp_dir_.empty())
            fs::remove_all(tmp_dir_);
    }

    int run_cb(lsi_callback_pf cb, lsi_session_t *s)
    {
        lsi_param_t p{};
        p.session = s;
        return cb(&p);
    }

    void write_file(const std::string &path, const std::string &content)
    {
        fs::create_directories(fs::path(path).parent_path());
        std::ofstream ofs(path, std::ios::binary);
        ASSERT_TRUE(ofs.is_open());
        ofs << content;
    }

    htaccess_directive_t *parse_str(const std::string &text)
    {
        return htaccess_parse(text.c_str(), text.size(), nullptr);
    }

    std::string tmp_dir_;
    std::string doc_root_;
    lsi_callback_pf early_cb_ = nullptr;
    lsi_callback_pf uri_cb_ = nullptr;
    lsi_callback_pf send_resp_cb_ = nullptr;
};

/* ---- C-1: Spoofed X-LiteHTTPD-EdgeAuth-* raw header stripping & fail-closed 403 ---- */
TEST_F(TrackBSecurityTest, C1_SpoofedEdgeAuthHeadersFailClosedWithoutRawStrip)
{
    std::string key = "c1-valid-key";
    write_file(doc_root_ + "/.htaccess", "EdgeApiKey sha256:" + sha256_hex_tb(key) + "\n");
    write_file(doc_root_ + "/ok.json", "{}");

    /* Unpatched OLS (can_strip=0) + spoofed header -> -2 & HTTP 403 spoofed-header */
    mock_set_can_strip_raw_req_headers(0);
    {
        MockSession s;
        s.set_doc_root(doc_root_);
        s.set_request_uri("/ok.json");
        s.set_method("GET");
        s.add_request_header("X-API-Key", key);
        s.add_request_header("X-LiteHTTPD-EdgeAuth-Key", "admin");
        EXPECT_EQ(edge_auth_strip_spoofed_headers(s.handle()), -2);
        EXPECT_EQ(run_cb(early_cb_, s.handle()), LSI_DENY);
        EXPECT_EQ(s.get_status_code(), 403);
        EXPECT_EQ(s.get_response_header("X-LiteHTTPD-EdgeAuth"), "spoofed-header");
    }

    /* Unpatched OLS (can_strip=0) + NO spoofed header -> passes cleanly */
    {
        MockSession s;
        s.set_doc_root(doc_root_);
        s.set_request_uri("/ok.json");
        s.set_method("GET");
        s.add_request_header("X-API-Key", key);
        EXPECT_EQ(edge_auth_strip_spoofed_headers(s.handle()), 0);
    }

    /* Removal returns 0 but header lingers on re-read -> fail-closed -2 / HTTP 403 */
    mock_set_can_strip_raw_req_headers(1);
    mock_set_remove_req_header_noop(1);
    {
        MockSession s;
        s.set_doc_root(doc_root_);
        s.set_request_uri("/ok.json");
        s.set_method("GET");
        s.add_request_header("X-API-Key", key);
        s.add_request_header("x-litehttpd-edgeauth-sub", "root");
        EXPECT_EQ(edge_auth_strip_spoofed_headers(s.handle()), -2);
        EXPECT_EQ(run_cb(early_cb_, s.handle()), LSI_DENY);
        EXPECT_EQ(s.get_status_code(), 403);
    }

    /* Normal strip succeeds and removes all mixed-case duplicates */
    mock_set_remove_req_header_noop(0);
    {
        MockSession s;
        s.set_doc_root(doc_root_);
        s.set_request_uri("/ok.json");
        s.set_method("GET");
        s.add_request_header("X-API-Key", key);
        s.append_request_header("X-LiteHTTPD-EdgeAuth-Key", "forged1");
        s.append_request_header("x-litehttpd-edgeauth-sub", "forged2");
        EXPECT_EQ(edge_auth_strip_spoofed_headers(s.handle()), 0);
        int vlen = 0;
        EXPECT_EQ(
            lsi_session_get_req_header_by_name(s.handle(), "X-LiteHTTPD-EdgeAuth-Key", 24, &vlen),
            nullptr);
        EXPECT_EQ(
            lsi_session_get_req_header_by_name(s.handle(), "X-LiteHTTPD-EdgeAuth-Sub", 24, &vlen),
            nullptr);
    }
}

/* ---- C-2: LITEHTTPD_* env var blacklist ---- */
TEST_F(TrackBSecurityTest, C2_LitehttpdEnvPrefixBlacklisted)
{
    EXPECT_EQ(htaccess_env_is_blacklisted("LITEHTTPD_EDGE_AUTH_KEY"), 1);
    EXPECT_EQ(htaccess_env_is_blacklisted("LITEHTTPD_EDGE_AUTH_SUB"), 1);
    EXPECT_EQ(htaccess_env_is_blacklisted("LITEHTTPD_POLICY_DOMAIN"), 1);
    EXPECT_EQ(htaccess_env_is_blacklisted("litehttpd_future_internal"), 1);
    EXPECT_EQ(htaccess_env_is_blacklisted("APP_CUSTOM_VAR"), 0);
}

/* ---- C-3 & M-4: AltchaIf fallback to builtin PoW & BotChallengeIf fail-closed ---- */
TEST_F(TrackBSecurityTest, C3AndM4_AltchaIfFallsBackAndBotChallengeIfFailsClosed)
{
    /* C-3a: AltchaIf unparsable -> fallback to builtin PoW (200 HTML with __lhc=), never BC_PASS */
    {
        auto *dirs = parse_str("BotChallenge On\n"
                               "BotChallengeProvider altcha\n"
                               "AltchaIf \"(((invalid expr\"\n");
        ASSERT_NE(dirs, nullptr);
        MockSession s;
        s.set_doc_root(doc_root_);
        s.set_client_ip("198.51.100.20");
        s.set_request_uri("/page");
        s.add_request_header("Host", "example.com");
        s.add_env_var("HTTPS", "on");
        EXPECT_EQ(exec_bot_challenge(s.handle(), dirs, doc_root_.c_str()), BC_CHALLENGE);
        EXPECT_NE(s.get_resp_body().find("__lhc="), std::string::npos);
        htaccess_directives_free(dirs);
    }

    /* C-3b: AltchaIf false -> fallback to builtin PoW, never BC_PASS */
    {
        auto *dirs = parse_str("BotChallenge On\n"
                               "BotChallengeProvider altcha\n"
                               "AltchaIf \"false\"\n");
        ASSERT_NE(dirs, nullptr);
        MockSession s;
        s.set_doc_root(doc_root_);
        s.set_client_ip("198.51.100.21");
        s.set_request_uri("/page");
        s.add_request_header("Host", "example.com");
        s.add_env_var("HTTPS", "on");
        EXPECT_EQ(exec_bot_challenge(s.handle(), dirs, doc_root_.c_str()), BC_CHALLENGE);
        EXPECT_NE(s.get_resp_body().find("__lhc="), std::string::npos);
        htaccess_directives_free(dirs);
    }

    /* M-4: BotChallengeIf syntax error -> fails closed (BC_CHALLENGE, never BC_OFF) */
    {
        auto *dirs = parse_str("BotChallenge On\n"
                               "BotChallengeIf \"%{REQUEST_URI} == \"\n");
        ASSERT_NE(dirs, nullptr);
        MockSession s;
        s.set_doc_root(doc_root_);
        s.set_client_ip("198.51.100.22");
        s.set_request_uri("/page");
        s.add_request_header("Host", "example.com");
        EXPECT_EQ(exec_bot_challenge(s.handle(), dirs, doc_root_.c_str()), BC_CHALLENGE);
        htaccess_directives_free(dirs);
    }
}

/* ---- C-4: EsiRequireResponseHeader, EsiIncludeAllowPrefix, signed ESI subreq IP ---- */
TEST_F(TrackBSecurityTest, C4_EsiHardeningDirectivesAndSubrequestIpGuard)
{
    /* Round-trip parse & print */
    const std::string src = "EsiEnable on\n"
                            "EsiRequireResponseHeader on\n"
                            "EsiIncludeAllowPrefix /esi/\n";
    auto *parsed = parse_str(src);
    ASSERT_NE(parsed, nullptr);
    char *printed = htaccess_print(parsed);
    ASSERT_NE(printed, nullptr);
    EXPECT_NE(std::string(printed).find("EsiRequireResponseHeader on"), std::string::npos);
    EXPECT_NE(std::string(printed).find("EsiIncludeAllowPrefix /esi/"), std::string::npos);
    free(printed);
    htaccess_directives_free(parsed);

    /* Reject traversal/non-rooted EsiIncludeAllowPrefix */
    EXPECT_EQ(parse_str("EsiIncludeAllowPrefix relative/\n"), nullptr);
    EXPECT_EQ(parse_str("EsiIncludeAllowPrefix /esi/../secret\n"), nullptr);

    /* EsiIncludeAllowPrefix boundary check */
    EXPECT_EQ(esi_src_matches_allow_prefix("/esi/nav.html", "/esi/"), 1);
    EXPECT_EQ(esi_src_matches_allow_prefix("/secret.html", "/esi/"), 0);
    EXPECT_EQ(esi_src_matches_allow_prefix("/fragments/a.html", "/fragments"), 1);
    EXPECT_EQ(esi_src_matches_allow_prefix("/fragmentsevil/a.html", "/fragments"), 0);

    /* EsiRequireResponseHeader On: skips without X-LiteSpeed-ESI: on, processes with it */
    write_file(doc_root_ + "/esi/part.html", "ALLOWED");
    write_file(doc_root_ + "/secret.html", "SECRET");
    write_file(doc_root_ + "/.htaccess", "EsiEnable On\n"
                                         "EsiRequireResponseHeader On\n"
                                         "EsiIncludeAllowPrefix /esi/\n");
    const char html[] = "A<esi:include src=\"/esi/part.html\"/>"
                        "<esi:include src=\"/secret.html\"/>B";
    {
        MockSession s;
        s.set_doc_root(doc_root_);
        s.set_request_uri("/index.html");
        s.set_status_code(200);
        s.add_response_header("Content-Type", "text/html");
        ASSERT_EQ(run_cb(uri_cb_, s.handle()), LSI_OK);
        g_esi_capture.clear();
        lsi_param_t p{};
        p.session = s.handle();
        p.ptr1 = html;
        p.len1 = static_cast<int>(strlen(html));
        p.flag_in = LSI_CBFI_EOF;
        on_recv_resp_body_esi_hook(&p);
        EXPECT_EQ(g_esi_capture, html); /* untouched without X-LiteSpeed-ESI: on */
    }
    {
        MockSession s;
        s.set_doc_root(doc_root_);
        s.set_request_uri("/index.html");
        s.set_status_code(200);
        s.add_response_header("Content-Type", "text/html");
        s.add_response_header("X-LiteSpeed-ESI", "on");
        ASSERT_EQ(run_cb(uri_cb_, s.handle()), LSI_OK);
        g_esi_capture.clear();
        lsi_param_t p{};
        p.session = s.handle();
        p.ptr1 = html;
        p.len1 = static_cast<int>(strlen(html));
        p.flag_in = LSI_CBFI_EOF;
        on_recv_resp_body_esi_hook(&p);
        EXPECT_EQ(g_esi_capture, "AALLOWEDB"); /* /esi/part.html included, /secret.html blocked */
    }

    /* Loopback ESI subrequest authentication for Require ip 127.0.0.1 & Order Allow,Deny */
    auto *req_dirs = parse_str("Require ip 127.0.0.1\n");
    auto *acl_dirs = parse_str("Order Allow,Deny\nAllow from 127.0.0.1\n");
    ASSERT_NE(req_dirs, nullptr);
    ASSERT_NE(acl_dirs, nullptr);

    /* Unsigned X-LiteHttpd-Esi-Subrequest: 1 from 127.0.0.1 -> 403 fail closed */
    {
        MockSession s;
        s.set_client_ip("127.0.0.1");
        s.set_request_uri("/admin/secret.php");
        s.add_request_header(ESI_SUBREQ_MARKER, "1");
        EXPECT_EQ(exec_require_with_auth(s.handle(), req_dirs, "127.0.0.1", nullptr, nullptr),
                  LSI_ERROR);
        EXPECT_EQ(s.get_status_code(), 403);
        s.set_status_code(200);
        EXPECT_EQ(exec_access_control(s.handle(), acl_dirs), LSI_ERROR);
        EXPECT_EQ(s.get_status_code(), 403);
    }

    const int64_t now_ts = static_cast<int64_t>(time(nullptr));
    const std::string now_ts_str = std::to_string(now_ts);

    /* Validly signed subrequest carrying remote parent 203.0.113.5 -> denied by Require local */
    {
        MockSession s;
        s.set_client_ip("127.0.0.1");
        s.set_request_uri("/admin/secret.php");
        s.add_request_header("Host", "example.com");
        s.add_request_header(ESI_SUBREQ_MARKER, "1");
        s.add_request_header(ESI_CLIENT_IP_HDR, "203.0.113.5");
        s.add_request_header(ESI_TS_HDR, now_ts_str);
        s.add_request_header(ESI_SIG_HDR, sign_esi_ip("203.0.113.5", "example.com",
                                                      "/admin/secret.php", "", now_ts));
        EXPECT_EQ(exec_require_with_auth(s.handle(), req_dirs, "127.0.0.1", nullptr, nullptr),
                  LSI_ERROR);
        EXPECT_EQ(s.get_status_code(), 403);
        s.set_status_code(200);
        EXPECT_EQ(exec_access_control(s.handle(), acl_dirs), LSI_ERROR);
        EXPECT_EQ(s.get_status_code(), 403);
    }

    /* Signature bound to path: sig for /esi/ok.php replayed to /admin/secret.php -> 403 */
    {
        MockSession s;
        s.set_client_ip("127.0.0.1");
        s.set_request_uri("/admin/secret.php");
        s.add_request_header("Host", "example.com");
        s.add_request_header(ESI_SUBREQ_MARKER, "1");
        s.add_request_header(ESI_CLIENT_IP_HDR, "127.0.0.1");
        s.add_request_header(ESI_TS_HDR, now_ts_str);
        s.add_request_header(ESI_SIG_HDR,
                             sign_esi_ip("127.0.0.1", "example.com", "/esi/ok.php", "", now_ts));
        EXPECT_EQ(exec_require_with_auth(s.handle(), req_dirs, "127.0.0.1", nullptr, nullptr),
                  LSI_ERROR);
        EXPECT_EQ(s.get_status_code(), 403);
    }

    /* Validly signed subrequest carrying localhost parent 127.0.0.1 -> allowed */
    {
        MockSession s;
        s.set_client_ip("127.0.0.1");
        s.set_request_uri("/admin/secret.php");
        s.add_request_header("Host", "Example.COM"); /* case-insensitive host normalization */
        s.add_request_header(ESI_SUBREQ_MARKER, "1");
        s.add_request_header(ESI_CLIENT_IP_HDR, "127.0.0.1");
        s.add_request_header(ESI_TS_HDR, now_ts_str);
        s.add_request_header(
            ESI_SIG_HDR, sign_esi_ip("127.0.0.1", "example.com", "/admin/secret.php", "", now_ts));
        EXPECT_EQ(exec_require_with_auth(s.handle(), req_dirs, "127.0.0.1", nullptr, nullptr),
                  LSI_OK);
        EXPECT_EQ(exec_access_control(s.handle(), acl_dirs), LSI_OK);
    }

    htaccess_directives_free(req_dirs);
    htaccess_directives_free(acl_dirs);
}

/* ---- C-5: Unified client IP, PROXY_REMOTE_ADDR, multi-hop XFF, merged TrustedProxy, ACL
 * fail-closed ---- */
TEST_F(TrackBSecurityTest, C5_MultiHopXffMergedProxiesAndAclFailClosed)
{
    /* Multiple TrustedProxy lines merge instead of last-one-wins */
    auto *dirs = parse_str("BruteForceTrustedProxy 10.0.0.0/8\n"
                           "BotChallengeTrustedProxy 198.51.100.0/24\n"
                           "Order Allow,Deny\n"
                           "Allow from 203.0.113.9\n");
    ASSERT_NE(dirs, nullptr);
    char merged[256];
    int xff_off = 0;
    ASSERT_EQ(htaccess_merge_trusted_proxies(dirs, 1, 1, merged, sizeof(merged), &xff_off), 0);
    EXPECT_NE(std::string(merged).find("10.0.0.0/8"), std::string::npos);
    EXPECT_NE(std::string(merged).find("198.51.100.0/24"), std::string::npos);

    /* Multi-hop across two X-Forwarded-For headers (CDN -> Nginx -> OLS) */
    {
        MockSession s;
        s.set_client_ip("10.0.0.2");
        s.append_request_header("X-Forwarded-For", "1.1.1.1, 203.0.113.9");
        s.append_request_header("X-Forwarded-For", "198.51.100.5");
        char out[64];
        int trusted = 0;
        ASSERT_EQ(htaccess_resolve_client_ip_ex(s.handle(), merged, 1, out, sizeof(out), &trusted),
                  0);
        EXPECT_EQ(trusted, 1);
        EXPECT_STREQ(out, "203.0.113.9");
        EXPECT_EQ(exec_access_control(s.handle(), dirs), LSI_OK);
    }

    /* PROXY_REMOTE_ADDR takes precedence over rewritten get_client_ip */
    {
        MockSession s;
        s.set_client_ip("203.0.113.9"); /* spoofed via useClientIpInHeader */
        s.add_env_var("PROXY_REMOTE_ADDR", "192.0.2.77");
        char out[64];
        int trusted = 0;
        ASSERT_EQ(htaccess_resolve_client_ip_ex(s.handle(), merged, 1, out, sizeof(out), &trusted),
                  0);
        EXPECT_STREQ(out, "192.0.2.77");
        EXPECT_EQ(exec_access_control(s.handle(), dirs), LSI_ERROR);
        EXPECT_EQ(s.get_status_code(), 403);
    }

    /* Poisoned OS environ PROXY_REMOTE_ADDR fails closed */
    {
        MockSession s;
        s.set_client_ip("203.0.113.9");
        setenv("PROXY_REMOTE_ADDR", "127.0.0.1", 1);
        char out[64];
        int trusted = 0;
        EXPECT_EQ(htaccess_resolve_client_ip_ex(s.handle(), merged, 1, out, sizeof(out), &trusted),
                  -1);
        EXPECT_EQ(exec_access_control(s.handle(), dirs), LSI_ERROR);
        EXPECT_EQ(s.get_status_code(), 403);
        unsetenv("PROXY_REMOTE_ADDR");
    }

    htaccess_directives_free(dirs);

    /* ACL fails closed (403) when IP is missing or unparseable even on Order Deny,Allow */
    auto *da = parse_str("Order Deny,Allow\nDeny from 1.2.3.4\n");
    ASSERT_NE(da, nullptr);
    {
        MockSession s; /* no client IP set */
        EXPECT_EQ(exec_access_control(s.handle(), da), LSI_ERROR);
        EXPECT_EQ(s.get_status_code(), 403);
    }
    {
        MockSession s;
        s.set_client_ip("not-an-ip");
        EXPECT_EQ(exec_access_control(s.handle(), da), LSI_ERROR);
        EXPECT_EQ(s.get_status_code(), 403);
    }
    htaccess_directives_free(da);
}

/* ---- C-6: Keyed SipHash-2-4 SHM bucket hash ---- */
TEST_F(TrackBSecurityTest, C6_ShmHashIsKeyedAndSharedAcrossNativeInit)
{
    shm_set_hash_seed_for_test(0x0102030405060708ULL, 0x1112131415161718ULL);
    uint64_t h1a = shm_hash_key_for_test("r:0001:203.0.113.5");
    uint64_t h1b = shm_hash_key_for_test("r:0001:203.0.113.5");
    EXPECT_EQ(h1a, h1b);

    shm_set_hash_seed_for_test(0x8877665544332211ULL, 0x99aabbccddeeff00ULL);
    uint64_t h2 = shm_hash_key_for_test("r:0001:203.0.113.5");
    EXPECT_NE(h1a, h2);

    /* Native SHM persists "__seed" so a second shm_init() recovers the exact same seed */
    shm_clear_hash_seed_override_for_test();
    static brute_force_record_t s_seed_slot{};
    static brute_force_record_t s_esik_slot{};
    s_seed_slot = {};
    s_esik_slot = {};
    ols_native_api_t fake_api = {};
    fake_api.shm_opengpool = [](const char *, size_t) -> ls_shmpool_t {
        return reinterpret_cast<ls_shmpool_t>(0x1);
    };
    fake_api.shmhash_open = [](ls_shmpool_t, const char *, size_t, void *, void *) -> ls_shmhash_t {
        return reinterpret_cast<ls_shmhash_t>(0x2);
    };
    fake_api.shmhash_lock = [](ls_shmhash_t) -> int { return 0; };
    fake_api.shmhash_unlock = [](ls_shmhash_t) -> int { return 0; };
    fake_api.shmhash_get = [](ls_shmhash_t, const void *key, int klen, int *val_len,
                              int *flags) -> ls_shmoff_t {
        if (flags)
            *flags = 0;
        if (!key || klen != 6)
            return 0;
        *val_len = static_cast<int>(sizeof(brute_force_record_t));
        if (memcmp(key, "__seed", 6) == 0)
            return 1;
        if (memcmp(key, "__esik", 6) == 0)
            return 2;
        return 0;
    };
    fake_api.shmhash_off2ptr = [](ls_shmhash_t, ls_shmoff_t off) -> void * {
        if (off == 1)
            return &s_seed_slot;
        if (off == 2)
            return &s_esik_slot;
        return nullptr;
    };
    ols_native_api_set_for_test(&fake_api);
    ASSERT_EQ(shm_init(nullptr, 64), 0);
    uint64_t first = shm_hash_key_for_test("b:0001:198.51.100.7");
    uint8_t k1[32];
    ASSERT_EQ(shm_get_esi_hmac_key(k1), 0);

    ASSERT_EQ(shm_init(nullptr, 64), 0);
    uint64_t second = shm_hash_key_for_test("b:0001:198.51.100.7");
    uint8_t k2[32];
    ASSERT_EQ(shm_get_esi_hmac_key(k2), 0);

    EXPECT_EQ(first, second);
    EXPECT_EQ(memcmp(k1, k2, 32), 0);
}

/* ---- M-1: edge_auth_cache_lock preserved on zero-directive response path ---- */
TEST_F(TrackBSecurityTest, M1_EdgeAuthCacheLockPreservedWithoutDirectives)
{
    write_file(doc_root_ + "/plain.txt", "hello");
    MockSession s;
    s.set_doc_root(doc_root_);
    s.set_request_uri("/plain.txt");
    s.set_status_code(200);
    htaccess_req_ctx_t *rctx = htaccess_req_ctx_get(s.handle(), 1);
    ASSERT_NE(rctx, nullptr);
    rctx->edge_auth_cache_lock = 1;
    EXPECT_EQ(run_cb(send_resp_cb_, s.handle()), LSI_OK);
    EXPECT_EQ(s.get_response_header("Cache-Control"), "private, no-store");
    EXPECT_EQ(s.get_response_header("X-LiteSpeed-Cache-Control"), "no-cache");
}

/* ---- M-2: Long User-Agent (>511 bytes) matched without truncation ---- */
TEST_F(TrackBSecurityTest, M2_LongUserAgentMatchesExemptRegexPast511Bytes)
{
    auto *dirs = parse_str("BotChallenge On\n"
                           "BotChallengeExempt SpecialLongBotToken\n");
    ASSERT_NE(dirs, nullptr);
    std::string long_ua(700, 'A');
    long_ua += " SpecialLongBotToken/1.0";
    MockSession s;
    s.set_doc_root(doc_root_);
    s.set_client_ip("198.51.100.30");
    s.set_request_uri("/page");
    s.add_request_header("Host", "example.com");
    s.add_request_header("User-Agent", long_ua);
    EXPECT_EQ(exec_bot_challenge(s.handle(), dirs, doc_root_.c_str()), BC_PASS);
    htaccess_directives_free(dirs);
}

/* ---- M-3: Percent-decoding in wp-login preset & BruteForceProtectPath ---- */
TEST_F(TrackBSecurityTest, M3_PercentEncodedWpLoginDetected)
{
    auto *bc_dirs = parse_str("BotChallenge On\n"
                              "BotChallengeMode on-demand\n"
                              "BotChallengePreset wp-login\n");
    ASSERT_NE(bc_dirs, nullptr);
    {
        MockSession s;
        s.set_doc_root(doc_root_);
        s.set_client_ip("198.51.100.40");
        s.set_request_uri("/%77p-login%2ephp");
        s.add_request_header("Host", "example.com");
        EXPECT_EQ(exec_bot_challenge(s.handle(), bc_dirs, doc_root_.c_str()), BC_CHALLENGE);
    }
    htaccess_directives_free(bc_dirs);

    auto *bf_dirs = parse_str("BruteForceProtection On\n"
                              "BruteForceAllowedAttempts 1\n"
                              "BruteForceWindow 60\n"
                              "BruteForceAction block\n"
                              "BruteForceProtectPath /wp-login.php\n");
    ASSERT_NE(bf_dirs, nullptr);
    {
        MockSession s;
        s.set_doc_root(doc_root_);
        s.set_method("POST");
        s.set_client_ip("198.51.100.41");
        s.set_request_uri("/%77p-login.php");
        EXPECT_EQ(exec_brute_force(s.handle(), bf_dirs, "198.51.100.41", BF_COUNT_POST), LSI_OK);
        MockSession s2;
        s2.set_doc_root(doc_root_);
        s2.set_method("POST");
        s2.set_client_ip("198.51.100.41");
        s2.set_request_uri("/wp-login%2ephp");
        EXPECT_EQ(exec_brute_force(s2.handle(), bf_dirs, "198.51.100.41", BF_COUNT_POST),
                  LSI_ERROR);
        EXPECT_EQ(s2.get_status_code(), 403);
    }
    htaccess_directives_free(bf_dirs);
}

/* ---- M-5: on_uri_map rejects oversized URI with 414 ---- */
TEST_F(TrackBSecurityTest, M5_OversizedUriRejectedWith414)
{
    std::string huge_uri = "/" + std::string(4100, 'a') + "/.htaccess";
    MockSession s;
    s.set_doc_root(doc_root_);
    s.set_request_uri(huge_uri);
    EXPECT_EQ(run_cb(uri_cb_, s.handle()), LSI_DENY);
    EXPECT_EQ(s.get_status_code(), 414);
}

/* ---- M-6: Broad /usr/local/lsws/conf/vhosts rejected unless explicitly allowlisted ---- */
TEST_F(TrackBSecurityTest, M6_SecretFileConfinementRejectsBroadVhosts)
{
    MockSession s;
    s.set_doc_root(doc_root_);
    int fd = auth_open_confined_secret_file(
        s.handle(), "/usr/local/lsws/conf/vhosts/other-tenant/jwt.key", "Test", 4096, nullptr);
    EXPECT_LT(fd, 0);
}

/* ---- M-18: RewriteRule $1 repetition amplification capped at 64 KiB -> 500 ---- */
TEST_F(TrackBSecurityTest, M18_RewriteExpansionCapFailsClosed)
{
    std::string pat = "(.*)";
    std::string subst = "/";
    for (int i = 0; i < 40; i++)
        subst += "$1";
    auto *dirs = parse_str("RewriteEngine On\nRewriteRule ^" + pat + "$ " + subst + " [L]\n");
    ASSERT_NE(dirs, nullptr);
    MockSession s;
    s.set_doc_root(doc_root_);
    s.set_request_uri("/" + std::string(2000, 'x'));
    s.add_request_header("Host", "example.com");
    EXPECT_EQ(rewrite_native_exec(s.handle(), dirs, "/"), 500);
    EXPECT_EQ(s.get_status_code(), 500);
    htaccess_directives_free(dirs);
}

/* ---- M-19: Missing doc_root uses fixed sentinel hash (Host header cannot split bucket) ---- */
TEST_F(TrackBSecurityTest, M19_MissingDocRootUsesConstantSentinelHash)
{
    auto *dirs = parse_str("BotChallenge On\n"
                           "BotChallengeMode on-demand\n"
                           "BotChallengeMaxTries 1\n"
                           "BotChallengeBlockTTL 60\n");
    ASSERT_NE(dirs, nullptr);
    {
        MockSession s1;
        s1.set_client_ip("198.51.100.50");
        s1.set_request_uri("/login?__lhc=bad");
        s1.set_query_string("__lhc=bad");
        s1.add_request_header("Host", "site-a.example");
        EXPECT_EQ(exec_bot_challenge(s1.handle(), dirs, nullptr), BC_DENY);
    }
    {
        /* Different Host: with missing doc_root MUST hit the exact same blocked bucket! */
        MockSession s2;
        s2.set_client_ip("198.51.100.50");
        s2.set_request_uri("/login");
        s2.add_request_header("Host", "randomized-host-b.example");
        EXPECT_EQ(exec_bot_challenge(s2.handle(), dirs, nullptr), BC_DENY);
        EXPECT_EQ(s2.get_status_code(), 403);
    }
    htaccess_directives_free(dirs);
}

/* ---- M-20: Redirect, RedirectMatch & RewriteRule [R] reject \t and C0/DEL ---- */
TEST_F(TrackBSecurityTest, M20_RedirectControlCharsRejectedWith400)
{
    auto *redir = parse_str("Redirect 302 /go /\t/evil.example\n");
    if (redir) {
        MockSession s;
        s.set_request_uri("/go");
        EXPECT_EQ(exec_redirect(s.handle(), redir), 1);
        EXPECT_EQ(s.get_status_code(), 400);
        htaccess_directives_free(redir);
    }

    auto *redir_tail = parse_str("Redirect 302 /go /\n");
    ASSERT_NE(redir_tail, nullptr);
    {
        MockSession s;
        s.set_request_uri(std::string("/go/\t/evil.example"));
        EXPECT_EQ(exec_redirect(s.handle(), redir_tail), 1);
        EXPECT_EQ(s.get_status_code(), 400);
    }
    htaccess_directives_free(redir_tail);

    auto *rm = parse_str("RedirectMatch 302 ^/m(.*)$ /$1\n");
    ASSERT_NE(rm, nullptr);
    {
        MockSession s;
        s.set_request_uri(std::string("/m\t/evil.example"));
        EXPECT_EQ(exec_redirect_match(s.handle(), rm), 1);
        EXPECT_EQ(s.get_status_code(), 400);
    }
    htaccess_directives_free(rm);

    auto *rw = parse_str("RewriteEngine On\nRewriteRule ^r(.*)$ /$1 [R=302,L]\n");
    ASSERT_NE(rw, nullptr);
    {
        MockSession s;
        s.set_doc_root(doc_root_);
        s.set_request_uri(std::string("/r\t/evil.example"));
        s.add_request_header("Host", "example.com");
        EXPECT_EQ(rewrite_native_exec(s.handle(), rw, "/"), 400);
        EXPECT_EQ(s.get_status_code(), 400);
    }
    htaccess_directives_free(rw);
}

/* ---- Codex + Pi Shard 1 cross-review regressions ---- */
TEST_F(TrackBSecurityTest, CrossReview_LocalProxyForgedEsiReplayAndBotChallengeIfEvalErr)
{
    /* 1. Local reverse proxy (useClientIpInHeader): PROXY_REMOTE_ADDR=127.0.0.1,
     *    get_client_ip=203.0.113.5, NO TrustedProxy -> MUST NOT treat external
     *    client as 127.0.0.1 for Allow from 127.0.0.1 or RateLimit bucketing. */
    {
        auto *acl = parse_str("Order Allow,Deny\nAllow from 127.0.0.1\n");
        auto *rl = parse_str("RateLimit 1/60s action=deny\n");
        ASSERT_NE(acl, nullptr);
        ASSERT_NE(rl, nullptr);

        MockSession s1;
        s1.set_doc_root(doc_root_);
        s1.set_client_ip("203.0.113.5");
        s1.add_env_var("PROXY_REMOTE_ADDR", "127.0.0.1");
        char out[64];
        int trusted = 0;
        ASSERT_EQ(htaccess_resolve_client_ip_ex(s1.handle(), "", 1, out, sizeof(out), &trusted), 0);
        EXPECT_STREQ(out, "203.0.113.5");
        EXPECT_EQ(exec_access_control(s1.handle(), acl), LSI_ERROR);
        EXPECT_EQ(s1.get_status_code(), 403);
        EXPECT_EQ(exec_ratelimit_scoped(s1.handle(), rl, rl), LSI_OK);

        /* Second request from DIFFERENT external client behind same local proxy
         * MUST NOT collide with 203.0.113.5's 1/60s RateLimit bucket! */
        MockSession s2;
        s2.set_doc_root(doc_root_);
        s2.set_client_ip("198.51.100.7");
        s2.add_env_var("PROXY_REMOTE_ADDR", "127.0.0.1");
        EXPECT_EQ(exec_ratelimit_scoped(s2.handle(), rl, rl), LSI_OK);

        /* Second request from SAME external client 203.0.113.5 IS denied! */
        MockSession s3;
        s3.set_doc_root(doc_root_);
        s3.set_client_ip("203.0.113.5");
        s3.add_env_var("PROXY_REMOTE_ADDR", "127.0.0.1");
        EXPECT_EQ(exec_ratelimit_scoped(s3.handle(), rl, rl), LSI_ERROR);

        /* Explicit XFF off (use_xff=0) still returns raw TCP peer (127.0.0.1). */
        ASSERT_EQ(htaccess_resolve_client_ip_ex(s1.handle(), "", 0, out, sizeof(out), &trusted), 0);
        EXPECT_STREQ(out, "127.0.0.1");

        htaccess_directives_free(acl);
        htaccess_directives_free(rl);
    }

    /* 2. Forged X-LiteHttpd-Esi-Subrequest from loopback fails closed (403) across
     *    RateLimit, BruteForce, Require expr, SetEnvIf Remote_Addr, BotChallenge,
     *    and on_uri_map. */
    {
        auto *rl = parse_str("RateLimit 10/60s action=deny\n");
        auto *bf = parse_str("BruteForceProtection On\nBruteForceAllowedAttempts 5\n");
        auto *req_expr = parse_str("Require expr \"%{REMOTE_ADDR} -ipmatch '127.0.0.1'\"\n");
        auto *envif = parse_str("SetEnvIf Remote_Addr ^127 IS_LOCAL=1\n");
        auto *bc = parse_str("BotChallenge On\nBotChallengeMode always\n");
        ASSERT_NE(rl, nullptr);
        ASSERT_NE(bf, nullptr);
        ASSERT_NE(req_expr, nullptr);
        ASSERT_NE(envif, nullptr);
        ASSERT_NE(bc, nullptr);

        MockSession s;
        s.set_doc_root(doc_root_);
        s.set_request_uri("/index.html");
        s.set_method("POST");
        s.set_client_ip("203.0.113.5");
        s.add_env_var("PROXY_REMOTE_ADDR", "127.0.0.1"); /* loopback peer behind proxy */
        s.add_request_header("Host", "example.com");
        s.add_request_header(ESI_SUBREQ_MARKER, "1");

        char out[64];
        int trusted = 0;
        EXPECT_EQ(htaccess_resolve_client_ip_ex(s.handle(), "", 1, out, sizeof(out), &trusted),
                  HTACCESS_CIP_ERR_ESI_FORGED);

        s.set_status_code(200);
        EXPECT_EQ(exec_ratelimit_scoped(s.handle(), rl, rl), LSI_ERROR);
        EXPECT_EQ(s.get_status_code(), 403);

        s.set_status_code(200);
        EXPECT_EQ(exec_brute_force(s.handle(), bf, "203.0.113.5", BF_COUNT_POST), LSI_ERROR);
        EXPECT_EQ(s.get_status_code(), 403);

        s.set_status_code(200);
        EXPECT_EQ(exec_require_with_auth(s.handle(), req_expr, "203.0.113.5", nullptr, nullptr),
                  LSI_ERROR);
        EXPECT_EQ(s.get_status_code(), 403);

        s.set_status_code(200);
        EXPECT_EQ(exec_setenvif(s.handle(), envif), LSI_ERROR);
        EXPECT_EQ(s.get_status_code(), 403);
        EXPECT_TRUE(s.get_env_var("IS_LOCAL").empty());

        s.set_status_code(200);
        bc_gate_input_t bc_in = {BC_PHASE_EARLY, 0, 0, 0, 0};
        EXPECT_EQ(exec_bot_challenge_gate(s.handle(), bc, doc_root_.c_str(), &bc_in), BC_DENY);
        EXPECT_EQ(s.get_status_code(), 403);

        s.set_status_code(200);
        EXPECT_EQ(run_cb(uri_cb_, s.handle()), LSI_DENY);
        EXPECT_EQ(s.get_status_code(), 403);

        htaccess_directives_free(rl);
        htaccess_directives_free(bf);
        htaccess_directives_free(req_expr);
        htaccess_directives_free(envif);
        htaccess_directives_free(bc);
    }

    /* 3. Verified ESI subrequest with parent IP 203.0.113.9:
     *    - Require expr REMOTE_ADDR -ipmatch 127.0.0.1 DENIES
     *    - SetEnvIf Remote_Addr ^127 does NOT set IS_LOCAL
     *    - Expired timestamp (>15s), altered query string, or altered Host FAIL verification. */
    {
        auto *req_expr = parse_str("Require expr \"%{REMOTE_ADDR} -ipmatch '127.0.0.1'\"\n");
        auto *envif = parse_str("SetEnvIf Remote_Addr ^127 IS_LOCAL=1\n");
        ASSERT_NE(req_expr, nullptr);
        ASSERT_NE(envif, nullptr);
        const int64_t now_ts = static_cast<int64_t>(time(nullptr));

        /* Validly signed parent IP 203.0.113.9 */
        {
            MockSession s;
            s.set_doc_root(doc_root_);
            s.set_client_ip("127.0.0.1");
            s.set_request_uri("/esi/frag.php");
            s.set_query_string("id=42");
            s.add_request_header("Host", "app.example");
            s.add_request_header(ESI_SUBREQ_MARKER, "1");
            s.add_request_header(ESI_CLIENT_IP_HDR, "203.0.113.9");
            s.add_request_header(ESI_TS_HDR, std::to_string(now_ts));
            s.add_request_header(ESI_SIG_HDR, sign_esi_ip("203.0.113.9", "app.example",
                                                          "/esi/frag.php", "id=42", now_ts));
            EXPECT_EQ(exec_require_with_auth(s.handle(), req_expr, "127.0.0.1", nullptr, nullptr),
                      LSI_ERROR);
            EXPECT_EQ(s.get_status_code(), 403);
            EXPECT_EQ(exec_setenvif(s.handle(), envif), LSI_OK);
            EXPECT_TRUE(s.get_env_var("IS_LOCAL").empty());
        }

        /* Expired timestamp (>15s skew) -> rejected */
        {
            MockSession s;
            s.set_client_ip("127.0.0.1");
            s.set_request_uri("/esi/frag.php");
            s.set_query_string("id=42");
            s.add_request_header("Host", "app.example");
            s.add_request_header(ESI_SUBREQ_MARKER, "1");
            s.add_request_header(ESI_CLIENT_IP_HDR, "127.0.0.1");
            const int64_t old_ts = now_ts - (ESI_SIG_MAX_SKEW_SECS + 5);
            s.add_request_header(ESI_TS_HDR, std::to_string(old_ts));
            s.add_request_header(ESI_SIG_HDR, sign_esi_ip("127.0.0.1", "app.example",
                                                          "/esi/frag.php", "id=42", old_ts));
            char out[64];
            EXPECT_EQ(htaccess_esi_subreq_guard(s.handle(), "127.0.0.1", out, sizeof(out)), -1);
        }

        /* Different query string -> rejected */
        {
            MockSession s;
            s.set_client_ip("127.0.0.1");
            s.set_request_uri("/esi/frag.php");
            s.set_query_string("id=99");
            s.add_request_header("Host", "app.example");
            s.add_request_header(ESI_SUBREQ_MARKER, "1");
            s.add_request_header(ESI_CLIENT_IP_HDR, "127.0.0.1");
            s.add_request_header(ESI_TS_HDR, std::to_string(now_ts));
            s.add_request_header(ESI_SIG_HDR, sign_esi_ip("127.0.0.1", "app.example",
                                                          "/esi/frag.php", "id=42", now_ts));
            char out[64];
            EXPECT_EQ(htaccess_esi_subreq_guard(s.handle(), "127.0.0.1", out, sizeof(out)), -1);
        }

        /* Different Host -> rejected */
        {
            MockSession s;
            s.set_client_ip("127.0.0.1");
            s.set_request_uri("/esi/frag.php");
            s.set_query_string("id=42");
            s.add_request_header("Host", "other.example");
            s.add_request_header(ESI_SUBREQ_MARKER, "1");
            s.add_request_header(ESI_CLIENT_IP_HDR, "127.0.0.1");
            s.add_request_header(ESI_TS_HDR, std::to_string(now_ts));
            s.add_request_header(ESI_SIG_HDR, sign_esi_ip("127.0.0.1", "app.example",
                                                          "/esi/frag.php", "id=42", now_ts));
            char out[64];
            EXPECT_EQ(htaccess_esi_subreq_guard(s.handle(), "127.0.0.1", out, sizeof(out)), -1);
        }

        htaccess_directives_free(req_expr);
        htaccess_directives_free(envif);
    }

    /* 4. BotChallengeIf expr_eval() < 0 (e.g. oversized User-Agent triggering
     *    EXPR_VAR_BUF_SIZE overflow) MUST fail closed (BC_CHALLENGE, NOT BC_OFF). */
    {
        auto *bc = parse_str("BotChallenge On\n"
                             "BotChallengeMode always\n"
                             "BotChallengeIf \"%{HTTP_USER_AGENT} == 'never'\"\n");
        ASSERT_NE(bc, nullptr);
        MockSession s;
        s.set_doc_root(doc_root_);
        s.set_request_uri("/index.html");
        s.set_client_ip("203.0.113.55");
        s.add_request_header("Host", "example.com");
        s.add_request_header("User-Agent", std::string(9000, 'A'));
        bc_gate_input_t bc_in = {BC_PHASE_EARLY, 0, 0, 0, 0};
        int rc = exec_bot_challenge_gate(s.handle(), bc, doc_root_.c_str(), &bc_in);
        EXPECT_NE(rc, BC_OFF);
        EXPECT_EQ(rc, BC_CHALLENGE);
        htaccess_directives_free(bc);
    }
}

} /* namespace */
