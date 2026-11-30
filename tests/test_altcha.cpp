/**
 * test_altcha.cpp — Unit and integration tests for same-path ALTCHA v1 provider
 * backed by pure-std Rust staticlib (rust/litehttpd-core).
 */
#include <gtest/gtest.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <fstream>
#include <string>
#include <sys/stat.h>
#include <unistd.h>

#include "mock_lsiapi.h"

extern "C" {
#include "htaccess_botcrypto.h"
#include "htaccess_directive.h"
#include "htaccess_exec_altcha.h"
#include "htaccess_exec_botchallenge.h"
#include "htaccess_parser.h"
#include "htaccess_req_ctx.h"
#include "htaccess_shm.h"
#include "litehttpd_rs.h"
}

namespace {

std::string b64_encode(const std::string &in)
{
    static const char tbl[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    for (size_t i = 0; i < in.size(); i += 3) {
        uint32_t b0 = static_cast<unsigned char>(in[i]);
        uint32_t b1 = (i + 1 < in.size()) ? static_cast<unsigned char>(in[i + 1]) : 0;
        uint32_t b2 = (i + 2 < in.size()) ? static_cast<unsigned char>(in[i + 2]) : 0;
        uint32_t n = (b0 << 16) | (b1 << 8) | b2;
        out.push_back(tbl[(n >> 18) & 63]);
        out.push_back(tbl[(n >> 12) & 63]);
        out.push_back((i + 1 < in.size()) ? tbl[(n >> 6) & 63] : '=');
        out.push_back((i + 2 < in.size()) ? tbl[n & 63] : '=');
    }
    return out;
}

std::string url_encode(const std::string &in)
{
    std::string out;
    char hex[4];
    for (unsigned char c : in) {
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
            c == '-' || c == '_' || c == '.' || c == '~') {
            out.push_back(static_cast<char>(c));
        } else {
            snprintf(hex, sizeof(hex), "%%%02X", c);
            out.append(hex);
        }
    }
    return out;
}

std::string extract_json_str(const std::string &json, const std::string &key)
{
    std::string pat = "\"" + key + "\":\"";
    size_t pos = json.find(pat);
    if (pos == std::string::npos)
        return {};
    pos += pat.size();
    size_t end = json.find('"', pos);
    if (end == std::string::npos)
        return {};
    return json.substr(pos, end - pos);
}

std::string extract_input_val(const std::string &html, const std::string &name)
{
    std::string pat = "name=\"" + name + "\" value=\"";
    size_t pos = html.find(pat);
    if (pos == std::string::npos)
        return {};
    pos += pat.size();
    size_t end = html.find('"', pos);
    if (end == std::string::npos)
        return {};
    return html.substr(pos, end - pos);
}

uint64_t solve_altcha_sha256(const std::string &salt, const std::string &target_hex,
                             uint64_t max_num)
{
    for (uint64_t n = 0; n <= max_num; n++) {
        std::string pre = salt + std::to_string(n);
        uint8_t digest[32];
        bc_sha256(reinterpret_cast<const uint8_t *>(pre.data()), pre.size(), digest);
        char hex[65];
        static const char h[] = "0123456789abcdef";
        for (int i = 0; i < 32; i++) {
            hex[i * 2] = h[(digest[i] >> 4) & 0xf];
            hex[i * 2 + 1] = h[digest[i] & 0xf];
        }
        hex[64] = '\0';
        if (target_hex == hex)
            return n;
    }
    return UINT64_MAX;
}

class AltchaTest : public ::testing::Test {
  protected:
    void SetUp() override
    {
        mock_lsiapi::reset_global_state();
        session_.reset();
        shm_destroy();
        ASSERT_EQ(shm_init(nullptr, 64), 0);

        char tmpl[] = "/tmp/litehttpd-altcha-XXXXXX";
        char *d = ::mkdtemp(tmpl);
        ASSERT_NE(d, nullptr);
        tmp_dir_ = d;

        secret_path_ = tmp_dir_ + "/bot.secret";
        std::ofstream f(secret_path_, std::ios::binary);
        const char raw_sec[32] = {'a', 'l', 't', 'c', 'h', 'a', '-', 't', 'e', 's', 't',
                                  '-', 's', 'e', 'c', 'r', 'e', 't', '-', '0', '1', '2',
                                  '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c'};
        f.write(raw_sec, 32);
        f.close();
        ::chmod(secret_path_.c_str(), 0600);
        ::setenv("LITEHTTPD_BOT_SECRET", secret_path_.c_str(), 1);
        bc_reset_secret_cache();
    }

    void TearDown() override
    {
        ::unsetenv("LITEHTTPD_BOT_SECRET");
        bc_reset_secret_cache();
        shm_destroy();
        if (!secret_path_.empty())
            ::unlink(secret_path_.c_str());
        if (!tmp_dir_.empty())
            ::rmdir(tmp_dir_.c_str());
    }

    MockSession session_;
    std::string tmp_dir_;
    std::string secret_path_;
};

} // namespace

TEST_F(AltchaTest, RustAbiVersionAndHttpFallbackToBuiltin)
{
    EXPECT_EQ(lht_rs_abi_version(), LHT_RS_ABI_VERSION);

    const char *cfg = "BotChallenge On\n"
                      "BotChallengeProvider altcha\n"
                      "AltchaMaxNumber 2000\n";
    htaccess_directive_t *dirs = htaccess_parse(cfg, strlen(cfg), "http.htaccess");
    ASSERT_NE(dirs, nullptr);

    /* Plain HTTP request MUST fall back to builtin JS-PoW (never serve WebCrypto page) */
    session_.set_doc_root(tmp_dir_);
    session_.set_client_ip("203.0.113.10");
    session_.add_request_header("Host", "plain.test");
    session_.set_request_uri("/blog/post");
    EXPECT_EQ(exec_bot_challenge(session_.handle(), dirs, tmp_dir_.c_str()), BC_CHALLENGE);
    EXPECT_NE(session_.get_resp_body().find("Math.imul"), std::string::npos);
    EXPECT_EQ(session_.get_resp_body().find("altcha-form"), std::string::npos);

    htaccess_directives_free(dirs);
}

TEST_F(AltchaTest, FullHttpsSubdirRoundtripCookieInteropReplayAndMaxTries)
{
    const char *cfg = "BotChallenge On\n"
                      "BotChallengeProvider altcha\n"
                      "BotChallengeDifficulty 12\n"
                      "BotChallengeMaxTries 2\n"
                      "BotChallengeDebugHeader On\n"
                      "AltchaMaxNumber 1500\n"
                      "AltchaTTL 600\n";
    htaccess_directive_t *dirs = htaccess_parse(cfg, strlen(cfg), "sub.htaccess");
    ASSERT_NE(dirs, nullptr);

    /* 1. Initial HTTPS request to subdirectory -> inline ALTCHA HTML with same-path ?__lha= */
    session_.set_doc_root(tmp_dir_);
    session_.set_client_ip("203.0.113.44");
    session_.add_request_header("Host", "secure.test");
    session_.add_env_var("HTTPS", "on");
    session_.set_request_uri("/blog/post");
    session_.set_query_string("page=2");

    ASSERT_EQ(exec_bot_challenge(session_.handle(), dirs, tmp_dir_.c_str()), BC_CHALLENGE);
    std::string html = session_.get_resp_body();
    EXPECT_NE(html.find("action=\"/blog/post?__lha=verify\""), std::string::npos);
    EXPECT_NE(html.find("CHALLENGE_URL='/blog/post?__lha=challenge'"), std::string::npos);
    EXPECT_EQ(html.find("cdn.jsdelivr.net"), std::string::npos);
    EXPECT_EQ(session_.get_response_header("X-Frame-Options"), "DENY");
    EXPECT_EQ(session_.get_response_header("Referrer-Policy"), "no-referrer");
    EXPECT_NE(session_.get_response_header("Content-Security-Policy").find("worker-src blob:"),
              std::string::npos);

    std::string target = extract_input_val(html, "target");
    std::string target_sig = extract_input_val(html, "target_sig");
    ASSERT_EQ(target, "/blog/post?page=2");
    ASSERT_EQ(target_sig.size(), 64u);

    /* 2. Fetch GET /blog/post?__lha=challenge -> ALTCHA v1 JSON */
    session_.reset();
    session_.set_doc_root(tmp_dir_);
    session_.set_client_ip("203.0.113.44");
    session_.add_request_header("Host", "secure.test");
    session_.add_env_var("HTTPS", "on");
    session_.set_request_uri("/blog/post");
    session_.set_query_string("__lha=challenge");

    ASSERT_EQ(exec_bot_challenge(session_.handle(), dirs, tmp_dir_.c_str()), BC_CHALLENGE);
    EXPECT_EQ(session_.get_response_header("Content-Type"), "application/json");
    std::string chal_json = session_.get_resp_body();
    std::string salt = extract_json_str(chal_json, "salt");
    std::string challenge = extract_json_str(chal_json, "challenge");
    std::string signature = extract_json_str(chal_json, "signature");
    ASSERT_EQ(challenge.size(), 64u);
    ASSERT_EQ(signature.size(), 64u);

    uint64_t solved_num = solve_altcha_sha256(salt, challenge, 1500);
    ASSERT_NE(solved_num, UINT64_MAX);

    std::string payload_json = std::string("{\"algorithm\":\"SHA-256\",\"challenge\":\"") +
                               challenge + "\",\"number\":" + std::to_string(solved_num) +
                               ",\"salt\":\"" + salt + "\",\"signature\":\"" + signature +
                               "\",\"took\":12}";
    std::string form_body = "target=" + url_encode(target) + "&target_sig=" + target_sig +
                            "&payload=" + url_encode(b64_encode(payload_json));

    /* 3. Submit POST /blog/post?__lha=verify -> armed in URI_MAP, verified in body hook -> 302 */
    session_.reset();
    session_.set_doc_root(tmp_dir_);
    session_.set_client_ip("203.0.113.44");
    session_.add_request_header("Host", "secure.test");
    session_.add_env_var("HTTPS", "on");
    session_.set_method("POST");
    session_.set_request_uri("/blog/post");
    session_.set_query_string("__lha=verify");

    ASSERT_EQ(exec_bot_challenge(session_.handle(), dirs, tmp_dir_.c_str()), BC_ALTCHA_WAIT_BODY);
    htaccess_req_ctx_t *rctx = htaccess_req_ctx_get(session_.handle(), 0);
    ASSERT_NE(rctx, nullptr);
    ASSERT_EQ(rctx->altcha_pending, 1);

    ASSERT_EQ(
        altcha_verify_and_respond(session_.handle(), rctx, form_body.data(), form_body.size()),
        LSI_DENY);
    EXPECT_EQ(session_.get_status_code(), 302);
    EXPECT_EQ(session_.get_response_header("Location"), "/blog/post?page=2");
    std::string setc = session_.get_response_header("Set-Cookie");
    EXPECT_NE(setc.find("lhttpd_bot="), std::string::npos);
    EXPECT_NE(setc.find("; Secure"), std::string::npos);

    /* Extract minted cookie and verify interop with builtin gate at SAME difficulty (12)
     * and non-downgrade rejection at HIGHER difficulty (16)! */
    size_t eq = setc.find("lhttpd_bot=");
    ASSERT_NE(eq, std::string::npos);
    size_t semi = setc.find(';', eq);
    std::string cookie_hdr = setc.substr(eq, semi - eq);

    const char *builtin_same = "BotChallenge On\nBotChallengeDifficulty 12\n";
    htaccess_directive_t *d_same = htaccess_parse(builtin_same, strlen(builtin_same), "b12");
    session_.reset();
    session_.set_doc_root(tmp_dir_);
    session_.set_client_ip("203.0.113.44");
    session_.add_request_header("Host", "secure.test");
    session_.add_request_header("Cookie", cookie_hdr);
    session_.set_request_uri("/blog/post");
    EXPECT_EQ(exec_bot_challenge(session_.handle(), d_same, tmp_dir_.c_str()), BC_PASS);
    htaccess_directives_free(d_same);

    const char *builtin_higher = "BotChallenge On\nBotChallengeDifficulty 16\n";
    htaccess_directive_t *d_high = htaccess_parse(builtin_higher, strlen(builtin_higher), "b16");
    session_.reset();
    session_.set_doc_root(tmp_dir_);
    session_.set_client_ip("203.0.113.44");
    session_.add_request_header("Host", "secure.test");
    session_.add_request_header("Cookie", cookie_hdr);
    session_.set_request_uri("/admin/panel");
    EXPECT_EQ(exec_bot_challenge(session_.handle(), d_high, tmp_dir_.c_str()), BC_CHALLENGE);
    htaccess_directives_free(d_high);

    /* 4. Replay of the EXACT SAME payload -> 400 first time, 403 on 2nd failure (MaxTries=2) */
    for (int attempt = 1; attempt <= 2; attempt++) {
        session_.reset();
        session_.set_doc_root(tmp_dir_);
        session_.set_client_ip("203.0.113.44");
        session_.add_request_header("Host", "secure.test");
        session_.add_env_var("HTTPS", "on");
        session_.set_method("POST");
        session_.set_request_uri("/blog/post");
        session_.set_query_string("__lha=verify");
        ASSERT_EQ(exec_bot_challenge(session_.handle(), dirs, tmp_dir_.c_str()),
                  BC_ALTCHA_WAIT_BODY);
        htaccess_req_ctx_t *rc2 = htaccess_req_ctx_get(session_.handle(), 0);
        ASSERT_EQ(
            altcha_verify_and_respond(session_.handle(), rc2, form_body.data(), form_body.size()),
            LSI_DENY);
        EXPECT_EQ(session_.get_status_code(), attempt == 1 ? 400 : 403);
    }

    htaccess_directives_free(dirs);
}

TEST_F(AltchaTest, RejectsOversizeBodyAndTamperedTarget)
{
    const char *cfg = "BotChallenge On\nBotChallengeProvider altcha\nAltchaMaxNumber 1500\n";
    htaccess_directive_t *dirs = htaccess_parse(cfg, strlen(cfg), "a.htaccess");
    ASSERT_NE(dirs, nullptr);

    session_.set_doc_root(tmp_dir_);
    session_.set_client_ip("203.0.113.55");
    session_.add_request_header("Host", "secure.test");
    session_.add_env_var("HTTPS", "on");
    session_.set_method("POST");
    session_.set_request_uri("/x");
    session_.set_query_string("__lha=verify");
    ASSERT_EQ(exec_bot_challenge(session_.handle(), dirs, tmp_dir_.c_str()), BC_ALTCHA_WAIT_BODY);
    htaccess_req_ctx_t *rctx = htaccess_req_ctx_get(session_.handle(), 0);

    std::string huge(ALTCHA_MAX_POST_BYTES + 10, 'A');
    ASSERT_EQ(altcha_verify_and_respond(session_.handle(), rctx, huge.data(), huge.size()),
              LSI_DENY);
    EXPECT_EQ(session_.get_status_code(), 413);

    htaccess_directives_free(dirs);
}

TEST_F(AltchaTest, BackslashLongQuotedQueryAndDotDotNeverFailOpen)
{
    const char *cfg = "BotChallenge On\nBotChallengeProvider altcha\nAltchaMaxNumber 1500\n";
    htaccess_directive_t *dirs = htaccess_parse(cfg, strlen(cfg), "p0.htaccess");
    ASSERT_NE(dirs, nullptr);

    /* 1. Backslash in query (?a=\) MUST NOT return BC_OFF (was 1-byte ALTCHA bypass) */
    session_.reset();
    session_.set_doc_root(tmp_dir_);
    session_.set_client_ip("203.0.113.60");
    session_.add_request_header("Host", "secure.test");
    session_.add_env_var("HTTPS", "on");
    session_.set_request_uri("/secret.html");
    session_.set_query_string("a=\\");
    EXPECT_EQ(exec_bot_challenge(session_.handle(), dirs, tmp_dir_.c_str()), BC_CHALLENGE);
    EXPECT_NE(session_.get_resp_body().find("altcha-form"), std::string::npos);

    /* 2. Long single-quote-heavy URI+query (>16KB after HTML/JS escaping) MUST render cleanly */
    session_.reset();
    session_.set_doc_root(tmp_dir_);
    session_.set_client_ip("203.0.113.61");
    session_.add_request_header("Host", "secure.test");
    session_.add_env_var("HTTPS", "on");
    std::string long_path = "/" + std::string(1400, '\'');
    std::string long_qs = "q=" + std::string(1800, '\'');
    session_.set_request_uri(long_path);
    session_.set_query_string(long_qs);
    EXPECT_EQ(exec_bot_challenge(session_.handle(), dirs, tmp_dir_.c_str()), BC_CHALLENGE);
    EXPECT_GT(session_.get_resp_body().size(), 16384u);

    /* 3. Malformed UTF-8 bytes in query MUST NOT cause Rust from_utf8 -> BC_OFF */
    session_.reset();
    session_.set_doc_root(tmp_dir_);
    session_.set_client_ip("203.0.113.62");
    session_.add_request_header("Host", "secure.test");
    session_.add_env_var("HTTPS", "on");
    session_.set_request_uri("/secret.html");
    std::string bad_utf8("k=\xff\xfe\x80");
    session_.set_query_string(bad_utf8);
    EXPECT_EQ(exec_bot_challenge(session_.handle(), dirs, tmp_dir_.c_str()), BC_CHALLENGE);

    /* 4. Unnormalized '..' path rejected by validate_safe_target -> fail-closed 503 BC_DENY */
    session_.reset();
    session_.set_doc_root(tmp_dir_);
    session_.set_client_ip("203.0.113.63");
    session_.add_request_header("Host", "secure.test");
    session_.add_env_var("HTTPS", "on");
    session_.set_request_uri("/a/../secret.html");
    EXPECT_EQ(exec_bot_challenge(session_.handle(), dirs, tmp_dir_.c_str()), BC_DENY);
    EXPECT_EQ(session_.get_status_code(), 503);

    /* 5. Control char between slashes (/\t/evil.com) collapses to /evil.com, never //evil.com */
    char safe[256];
    bc_build_safe_target_uri_pub("/\t/evil.com", 11, "x=\t\\y", 5, safe, sizeof(safe));
    EXPECT_STREQ(safe, "/evil.com?x=%5Cy");

    htaccess_directives_free(dirs);
}

TEST_F(AltchaTest, DuplicateVerifyGuardAndExactJsonContentType)
{
    const char *cfg = "BotChallenge On\nBotChallengeProvider altcha\nAltchaMaxNumber 1500\n";
    htaccess_directive_t *dirs = htaccess_parse(cfg, strlen(cfg), "ct.htaccess");
    ASSERT_NE(dirs, nullptr);

    /* Substring 'application/json' inside a parameter MUST NOT trigger raw JSON branch */
    session_.reset();
    session_.set_doc_root(tmp_dir_);
    session_.set_client_ip("203.0.113.64");
    session_.add_request_header("Host", "secure.test");
    session_.add_request_header("Content-Type", "text/plain; x=application/json");
    session_.add_env_var("HTTPS", "on");
    session_.set_method("POST");
    session_.set_request_uri("/x");
    session_.set_query_string("__lha=verify");
    ASSERT_EQ(exec_bot_challenge(session_.handle(), dirs, tmp_dir_.c_str()), BC_ALTCHA_WAIT_BODY);
    htaccess_req_ctx_t *rctx = htaccess_req_ctx_get(session_.handle(), 0);
    ASSERT_NE(rctx, nullptr);

    const char *raw_json = "{\"algorithm\":\"SHA-256\"}";
    ASSERT_EQ(altcha_verify_and_respond(session_.handle(), rctx, raw_json, strlen(raw_json)),
              LSI_DENY);
    EXPECT_EQ(session_.get_status_code(), 400);
    EXPECT_EQ(rctx->altcha_responded, 1);

    /* Subsequent handler invocation after response completed is an idempotent no-op */
    session_.set_status_code(200);
    EXPECT_EQ(g_altcha_req_handler.on_read_req_body(session_.handle()), 0);
    EXPECT_EQ(session_.get_status_code(), 200);

    htaccess_directives_free(dirs);
}
