/**
 * test_acl_host_specs.cpp - Apache host-spec forms for Allow/Deny and Require ip
 *
 * Covers env=VAR / env=!VAR, partial addresses, dotted netmasks and the
 * mod_access_compat default order (Deny,Allow) when no Order is present.
 */
#include <gtest/gtest.h>
#include <cstdlib>
#include <cstring>
#include <string>

#include "mock_lsiapi.h"

extern "C" {
#include "htaccess_cidr.h"
#include "htaccess_directive.h"
#include "htaccess_exec_acl.h"
#include "htaccess_exec_env.h"
#include "htaccess_exec_require.h"
#include "htaccess_parser.h"
}

class AclHostSpecTest : public ::testing::Test {
  protected:
    void SetUp() override
    {
        mock_lsiapi::reset_global_state();
        session_.reset();
    }

    int acl(const std::string &conf, const char *ip)
    {
        session_.set_client_ip(ip);
        auto *d = htaccess_parse(conf.c_str(), conf.size(), "t");
        EXPECT_NE(d, nullptr);
        for (auto *c = d; c; c = c->next)
            if (c->type == DIR_SETENVIF_NOCASE)
                exec_setenvif(session_.handle(), c);
        int rc = exec_access_control(session_.handle(), d);
        htaccess_directives_free(d);
        return rc;
    }

    int require(const std::string &conf, const char *ip)
    {
        session_.set_client_ip(ip);
        auto *d = htaccess_parse(conf.c_str(), conf.size(), "t");
        EXPECT_NE(d, nullptr);
        int rc = exec_require(session_.handle(), d, ip, 0);
        htaccess_directives_free(d);
        return rc;
    }

    MockSession session_;
};

TEST_F(AclHostSpecTest, DenyFromEnvBlocksBadBot)
{
    const std::string conf = "SetEnvIfNoCase User-Agent \"evilbot\" bad_bot\n"
                             "Order Allow,Deny\nAllow from all\nDeny from env=bad_bot\n";
    session_.add_request_header("User-Agent", "EvilBot/1.0");
    EXPECT_EQ(acl(conf, "203.0.113.7"), LSI_ERROR);
    session_.reset();
    session_.add_request_header("User-Agent", "Mozilla/5.0");
    EXPECT_EQ(acl(conf, "203.0.113.7"), LSI_OK);
}

TEST_F(AclHostSpecTest, NegatedEnv)
{
    const std::string conf = "Order Allow,Deny\nAllow from all\nDeny from env=!trusted\n";
    EXPECT_EQ(acl(conf, "203.0.113.7"), LSI_ERROR);
    session_.add_env_var("trusted", "1");
    EXPECT_EQ(acl(conf, "203.0.113.7"), LSI_OK);
}

TEST_F(AclHostSpecTest, AllowFromEnvAppliesToIpv6Clients)
{
    const std::string conf = "Order Deny,Allow\nDeny from all\nAllow from env=let_me_in\n";
    EXPECT_EQ(acl(conf, "2001:db8::1"), LSI_ERROR);
    session_.add_env_var("let_me_in", "1");
    EXPECT_EQ(acl(conf, "2001:db8::1"), LSI_OK);
}

TEST_F(AclHostSpecTest, PartialAddressesAndNetmasks)
{
    const std::string pre = "Order Allow,Deny\nAllow from all\n";
    for (const char *rule :
         {"10", "10.", "10.1", "10.1.", "10.1.2", "10.1.2.", "10.1.0.0/255.255.0.0"}) {
        const std::string conf = pre + "Deny from " + rule + "\n";
        EXPECT_EQ(acl(conf, "10.1.2.3"), LSI_ERROR) << rule;
        EXPECT_EQ(acl(conf, "11.1.2.3"), LSI_OK) << rule;
    }
    EXPECT_EQ(acl(pre + "Deny from 10.1\n", "10.2.0.1"), LSI_OK);
}

TEST_F(AclHostSpecTest, DefaultOrderIsDenyAllow)
{
    EXPECT_EQ(acl("Deny from 198.51.100.7\n", "203.0.113.7"), LSI_OK);
    EXPECT_EQ(acl("Deny from 198.51.100.7\n", "198.51.100.7"), LSI_ERROR);
    EXPECT_EQ(acl("Deny from all\n", "203.0.113.7"), LSI_ERROR);
    EXPECT_EQ(acl("Deny from all\nAllow from 203.0.113.0/24\n", "203.0.113.7"), LSI_OK);
}

TEST_F(AclHostSpecTest, RequireIpTrailingDotAndNetmask)
{
    EXPECT_EQ(require("Require ip 10.1.\n", "10.1.2.3"), LSI_OK);
    EXPECT_EQ(require("Require ip 10.1.\n", "10.2.2.3"), LSI_ERROR);
    EXPECT_EQ(require("Require ip 10.1.0.0/255.255.0.0\n", "10.1.2.3"), LSI_OK);
    EXPECT_EQ(require("<RequireAll>\nRequire all granted\n"
                      "Require not ip 10.1.0.0/255.255.0.0\n</RequireAll>\n",
                      "10.1.2.3"),
              LSI_ERROR);
}

TEST_F(AclHostSpecTest, ValidAllAndEnvDoNotEmitUnmatchableHostWarning)
{
    const std::string conf =
        "Allow from all\nDeny from ALL\nAllow from env=OK\nDeny from env=!SAFE\n";
    auto *d = htaccess_parse(conf.c_str(), conf.size(), "t");
    ASSERT_NE(d, nullptr);
    htaccess_directives_free(d);
    EXPECT_TRUE(mock_lsiapi::get_log_records().empty());
}

TEST_F(AclHostSpecTest, HostnameAndEmptyEnvEmitAccurateWarning)
{
    const std::string conf =
        "Allow from good.example.com\nDeny from bad.example.com\nDeny from env=\n";
    auto *d = htaccess_parse(conf.c_str(), conf.size(), "t");
    ASSERT_NE(d, nullptr);
    htaccess_directives_free(d);
    const auto &logs = mock_lsiapi::get_log_records();
    ASSERT_EQ(logs.size(), 3u);
    EXPECT_NE(logs[0].message.find("'Allow from good.example.com'"), std::string::npos);
    EXPECT_NE(logs[1].message.find("'Deny from bad.example.com'"), std::string::npos);
    EXPECT_NE(logs[2].message.find("'Deny from env='"), std::string::npos);
}
