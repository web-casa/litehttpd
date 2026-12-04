#include <gtest/gtest.h>
#include <string.h>
#include <stdlib.h>

#include "mock_lsiapi.h"

extern "C" {
#include "htaccess_directive.h"
#include "htaccess_exec_cache.h"
}

TEST(CacheBridge, ParsePublic)
{
    EXPECT_EQ(cache_bridge_parse_enable("public"), 1);
    EXPECT_EQ(cache_bridge_parse_enable("PUBLIC"), 1);
    EXPECT_EQ(cache_bridge_parse_enable("Public"), 1);
}

TEST(CacheBridge, ParsePrivate)
{
    EXPECT_EQ(cache_bridge_parse_enable("private"), 2);
    EXPECT_EQ(cache_bridge_parse_enable("PRIVATE"), 2);
}

TEST(CacheBridge, ParseOff)
{
    EXPECT_EQ(cache_bridge_parse_enable("off"), 0);
    EXPECT_EQ(cache_bridge_parse_enable(NULL), 0);
    EXPECT_EQ(cache_bridge_parse_enable("invalid"), 0);
}

TEST(CacheBridge, BuildHeaderPublic)
{
    cache_bridge_config_t cfg = {};
    cfg.enabled = 1;
    cfg.default_expire = 3600;
    char buf[128];
    cache_bridge_build_header(&cfg, buf, sizeof(buf));
    EXPECT_STREQ(buf, "public,max-age=3600");
}

TEST(CacheBridge, BuildHeaderDefaultAge)
{
    /* No expire specified → default 3600 */
    cache_bridge_config_t cfg = {};
    cfg.enabled = 1;
    char buf[128];
    cache_bridge_build_header(&cfg, buf, sizeof(buf));
    EXPECT_STREQ(buf, "public,max-age=3600");
}

TEST(CacheBridge, BuildHeaderPrivate)
{
    cache_bridge_config_t cfg = {};
    cfg.enabled = 2;
    cfg.default_expire = 120;
    char buf[128];
    cache_bridge_build_header(&cfg, buf, sizeof(buf));
    EXPECT_STREQ(buf, "private,max-age=120");
}

TEST(CacheBridge, BuildHeaderOff)
{
    cache_bridge_config_t cfg = {};
    cfg.enabled = 0;
    char buf[128];
    cache_bridge_build_header(&cfg, buf, sizeof(buf));
    EXPECT_STREQ(buf, "off");
}

TEST(CacheBridge, BuildHeaderMaxExpireOverrides)
{
    cache_bridge_config_t cfg = {};
    cfg.enabled = 1;
    cfg.max_expire = 7200;
    cfg.default_expire = 3600;
    char buf[128];
    cache_bridge_build_header(&cfg, buf, sizeof(buf));
    EXPECT_STREQ(buf, "public,max-age=7200");
}

/* ==================================================================
 *  esi=on modifier (LSWS syntax)
 * ================================================================== */

TEST(CacheBridge, ParseEnableWithEsiModifier)
{
    EXPECT_EQ(cache_bridge_parse_enable("public,esi=on"), 1);
    EXPECT_EQ(cache_bridge_parse_enable("private,esi=on"), 2);
    EXPECT_EQ(cache_bridge_parse_enable("public"), 1); /* bare still works */
}

TEST(CacheBridge, BuildHeaderWithEsiOn)
{
    cache_bridge_config_t cfg = {};
    cfg.enabled = 1;
    cfg.max_expire = 1800;
    cfg.esi = 1;
    char buf[128];
    cache_bridge_build_header(&cfg, buf, sizeof(buf));
    EXPECT_STREQ(buf, "public,max-age=1800,esi=on");
}

TEST(CacheBridge, BuildHeaderWithoutEsi)
{
    cache_bridge_config_t cfg = {};
    cfg.enabled = 1;
    cfg.max_expire = 1800;
    cfg.esi = 0;
    char buf[128];
    cache_bridge_build_header(&cfg, buf, sizeof(buf));
    EXPECT_STREQ(buf, "public,max-age=1800");
}

TEST(CacheBridge, ExecSetsExact25ByteHeaderName)
{
    MockSession session;
    auto *d = static_cast<htaccess_directive_t *>(calloc(1, sizeof(htaccess_directive_t)));
    d->type = DIR_CACHE_ENABLE;
    d->value = strdup("public");

    EXPECT_EQ(exec_cache_bridge(session.handle(), d), LSI_OK);
    /* Previously truncated to 24 bytes ("X-LiteSpeed-Cache-Contro") */
    EXPECT_FALSE(session.has_response_header("X-LiteSpeed-Cache-Contro"));
    EXPECT_TRUE(session.has_response_header("X-LiteSpeed-Cache-Control"));
    EXPECT_EQ(session.get_response_header("X-LiteSpeed-Cache-Control"), "public,max-age=3600");

    free(d->value);
    free(d);
}

TEST(CacheBridge, OverridesExistingHeaderAndResetsEsiOnDeeperRule)
{
    MockSession session;
    session.add_response_header("X-LiteSpeed-Cache-Control", "public,max-age=60,esi=on");

    auto *d1 = static_cast<htaccess_directive_t *>(calloc(1, sizeof(htaccess_directive_t)));
    d1->type = DIR_CACHE_ENABLE;
    d1->value = strdup("public,ESI=ON");
    auto *d2 = static_cast<htaccess_directive_t *>(calloc(1, sizeof(htaccess_directive_t)));
    d2->type = DIR_CACHE_ENABLE;
    d2->value = strdup("public");
    d1->next = d2;

    EXPECT_EQ(exec_cache_bridge(session.handle(), d1), LSI_OK);
    EXPECT_EQ(lsi_session_get_resp_header_count(session.handle(), "X-LiteSpeed-Cache-Control", 25),
              1);
    EXPECT_EQ(session.get_response_header("X-LiteSpeed-Cache-Control"), "public,max-age=3600");

    free(d1->value);
    free(d1);
    free(d2->value);
    free(d2);
}

TEST(CacheBridge, PublicEnableRespectsErrorStatusSetCookieAndPrivateCacheControl)
{
    auto *d = static_cast<htaccess_directive_t *>(calloc(1, sizeof(htaccess_directive_t)));
    d->type = DIR_CACHE_ENABLE;
    d->value = strdup("public");

    /* 1. HTTP 500 error status -> must NOT mark public cacheable */
    {
        MockSession s;
        lsi_session_set_status(s.handle(), 500);
        EXPECT_EQ(exec_cache_bridge(s.handle(), d), LSI_OK);
        EXPECT_FALSE(s.has_response_header("X-LiteSpeed-Cache-Control"));
    }

    /* 2. Set-Cookie response -> must NOT mark public cacheable */
    {
        MockSession s;
        lsi_session_set_status(s.handle(), 200);
        s.add_response_header("Set-Cookie", "PHPSESSID=abc123; Path=/; HttpOnly");
        EXPECT_EQ(exec_cache_bridge(s.handle(), d), LSI_OK);
        EXPECT_FALSE(s.has_response_header("X-LiteSpeed-Cache-Control"));
    }

    /* 3. Standard Cache-Control: private, no-store (even past 255 bytes) -> must NOT downgrade */
    {
        MockSession s;
        lsi_session_set_status(s.handle(), 200);
        std::string long_cc(300, 'x');
        long_cc += ", private, no-store";
        s.add_response_header("Cache-Control", long_cc);
        EXPECT_EQ(exec_cache_bridge(s.handle(), d), LSI_OK);
        EXPECT_FALSE(s.has_response_header("X-LiteSpeed-Cache-Control"));
    }

    free(d->value);
    free(d);
}

TEST(CacheBridge, CacheDisableAndLookupHelpers)
{
    MockSession s;
    auto *d = static_cast<htaccess_directive_t *>(calloc(1, sizeof(htaccess_directive_t)));
    d->type = DIR_CACHE_DISABLE;

    EXPECT_EQ(cache_bridge_parse_lookup("public on"), 1);
    EXPECT_EQ(cache_bridge_parse_lookup("private off"), 0);
    EXPECT_EQ(cache_bridge_parse_lookup("invalid"), -1);
    EXPECT_EQ(cache_bridge_value_has_esi_on("public,max-age=60,ESI=ON", 24), 1);
    EXPECT_EQ(cache_bridge_value_has_esi_on("public,max-age=60,esi=\"on\"", 26), 1);
    EXPECT_EQ(cache_bridge_value_has_esi_on("public, esi = 'on'", 18), 1);
    EXPECT_EQ(cache_bridge_value_has_esi_on("public,esi=off", 14), 0);
    EXPECT_EQ(cache_bridge_value_has_esi_on("public,max-age=60", 17), 0);
    EXPECT_EQ(cache_bridge_should_disable_lookup(d), 1);

    EXPECT_EQ(exec_cache_bridge(s.handle(), d), LSI_OK);
    EXPECT_EQ(s.get_response_header("X-LiteSpeed-Cache-Control"), "no-cache");
    free(d);

    /* Scoped CacheLookup tracking: public off + private on keeps public disabled;
     * private cache + public off keeps private enabled. */
    {
        auto *lk_pub = static_cast<htaccess_directive_t *>(calloc(1, sizeof(htaccess_directive_t)));
        auto *lk_priv =
            static_cast<htaccess_directive_t *>(calloc(1, sizeof(htaccess_directive_t)));
        lk_pub->type = DIR_CACHE_LOOKUP;
        lk_pub->value = strdup("public off");
        lk_priv->type = DIR_CACHE_LOOKUP;
        lk_priv->value = strdup("private on");
        lk_pub->next = lk_priv;

        EXPECT_EQ(cache_bridge_should_disable_lookup(lk_pub), 1);
        MockSession ms;
        EXPECT_EQ(exec_cache_bridge(ms.handle(), lk_pub), LSI_OK);
        EXPECT_EQ(ms.get_response_header("X-LiteSpeed-Cache-Control"), "no-cache");

        auto *ce_priv =
            static_cast<htaccess_directive_t *>(calloc(1, sizeof(htaccess_directive_t)));
        ce_priv->type = DIR_CACHE_ENABLE;
        ce_priv->value = strdup("private");
        auto *ce_lk_pub_off =
            static_cast<htaccess_directive_t *>(calloc(1, sizeof(htaccess_directive_t)));
        ce_lk_pub_off->type = DIR_CACHE_LOOKUP;
        ce_lk_pub_off->value = strdup("public off");
        ce_priv->next = ce_lk_pub_off;

        EXPECT_EQ(cache_bridge_should_disable_lookup(ce_priv), 1);
        MockSession ps;
        EXPECT_EQ(exec_cache_bridge(ps.handle(), ce_priv), LSI_OK);
        EXPECT_EQ(ps.get_response_header("X-LiteSpeed-Cache-Control"), "private,max-age=3600");

        /* CacheEnable public after CacheLookup public off must NOT clear lookup veto */
        auto *lk_then_en_off =
            static_cast<htaccess_directive_t *>(calloc(1, sizeof(htaccess_directive_t)));
        auto *lk_then_en_pub =
            static_cast<htaccess_directive_t *>(calloc(1, sizeof(htaccess_directive_t)));
        lk_then_en_off->type = DIR_CACHE_LOOKUP;
        lk_then_en_off->value = strdup("public off");
        lk_then_en_pub->type = DIR_CACHE_ENABLE;
        lk_then_en_pub->value = strdup("public");
        lk_then_en_off->next = lk_then_en_pub;

        EXPECT_EQ(cache_bridge_should_disable_lookup(lk_then_en_off), 1);
        MockSession lms;
        EXPECT_EQ(exec_cache_bridge(lms.handle(), lk_then_en_off), LSI_OK);
        EXPECT_EQ(lms.get_response_header("X-LiteSpeed-Cache-Control"), "no-cache");

        free(lk_pub->value);
        free(lk_pub);
        free(lk_priv->value);
        free(lk_priv);
        free(ce_priv->value);
        free(ce_priv);
        free(ce_lk_pub_off->value);
        free(ce_lk_pub_off);
        free(lk_then_en_off->value);
        free(lk_then_en_off);
        free(lk_then_en_pub->value);
        free(lk_then_en_pub);
    }

    /* Snapshot failure preserves upstream Cache-Control instead of removing it on restore */
    {
        MockSession fs;
        fs.add_response_header("Cache-Control", "private, no-store");
        fs.set_fail_resp_header_read(true);
        htaccess_cc_snapshot_t snap;
        EXPECT_EQ(htaccess_cc_snapshot_capture(fs.handle(), &snap), -1);
        EXPECT_EQ(snap.failed, 1);
        fs.set_fail_resp_header_read(false);
        EXPECT_EQ(htaccess_cc_snapshot_restore_and_free(fs.handle(), &snap, 1), 0);
        EXPECT_EQ(fs.get_response_header("Cache-Control"), "private, no-store");
    }

    /* RFC 9111 §5.2.2.7 qualified `private="X-User-Token"` blocks public CacheEnable */
    {
        EXPECT_EQ(
            cache_bridge_value_has_token("max-age=60, private=\"X-User-Token\"", 34, "private"), 1);
        EXPECT_EQ(cache_bridge_value_has_bare_token("max-age=60, private=\"X-User-Token\"", 34,
                                                    "private"),
                  0);
        EXPECT_EQ(cache_bridge_value_has_bare_token("private, max-age=60", 19, "private"), 1);

        auto *ce_pub = static_cast<htaccess_directive_t *>(calloc(1, sizeof(htaccess_directive_t)));
        ce_pub->type = DIR_CACHE_ENABLE;
        ce_pub->value = strdup("public");
        MockSession qs;
        qs.set_status_code(200);
        qs.add_response_header("Cache-Control", "max-age=60, private=\"X-User-Token\"");
        EXPECT_EQ(exec_cache_bridge(qs.handle(), ce_pub), LSI_OK);
        EXPECT_FALSE(qs.has_response_header("X-LiteSpeed-Cache-Control"));

        /* Escaped quote inside parameter value (`foo="abc\" xyz ", private`) AND malformed
         * unclosed quotes (`foo="unclosed, private`) both preserve/enforce privacy veto */
        const char *esc_cc = "foo=\"abc\\\" xyz \", private";
        EXPECT_EQ(cache_bridge_value_has_malformed_quote(esc_cc, strlen(esc_cc)), 0);
        EXPECT_EQ(cache_bridge_value_has_token(esc_cc, strlen(esc_cc), "private"), 1);

        const char *bad_cc = "foo=\"unclosed, private";
        EXPECT_EQ(cache_bridge_value_has_malformed_quote(bad_cc, strlen(bad_cc)), 1);
        EXPECT_EQ(cache_bridge_value_is_optout(bad_cc, strlen(bad_cc)), 1);

        MockSession esc_s;
        esc_s.set_status_code(200);
        esc_s.add_response_header("Cache-Control", esc_cc);
        EXPECT_EQ(exec_cache_bridge(esc_s.handle(), ce_pub), LSI_OK);
        EXPECT_FALSE(esc_s.has_response_header("X-LiteSpeed-Cache-Control"));

        MockSession bad_s;
        bad_s.set_status_code(200);
        bad_s.add_response_header("Cache-Control", bad_cc);
        EXPECT_EQ(exec_cache_bridge(bad_s.handle(), ce_pub), LSI_OK);
        EXPECT_FALSE(bad_s.has_response_header("X-LiteSpeed-Cache-Control"));

        /* Quoted-pair escaped zero TTL (`max-age="\0"`, `s-maxage="\0\0"`) and `esi="\o\n"` */
        const char *esc_zero = "public, max-age=\"\\0\"";
        const char *esc_szero = "public, s-maxage=\"\\0\\0\"";
        const char *esc_esi = "public, max-age=60, esi=\"\\o\\n\"";
        EXPECT_EQ(cache_bridge_value_has_zero_ttl(esc_zero, strlen(esc_zero)), 1);
        EXPECT_EQ(cache_bridge_value_has_zero_ttl(esc_szero, strlen(esc_szero)), 1);
        EXPECT_EQ(cache_bridge_value_has_esi_on(esc_esi, strlen(esc_esi)), 1);

        MockSession esc_z_s;
        esc_z_s.set_status_code(200);
        esc_z_s.add_response_header("Cache-Control", esc_zero);
        EXPECT_EQ(exec_cache_bridge(esc_z_s.handle(), ce_pub), LSI_OK);
        EXPECT_FALSE(esc_z_s.has_response_header("X-LiteSpeed-Cache-Control"));

        free(ce_pub->value);
        free(ce_pub);
    }
}
