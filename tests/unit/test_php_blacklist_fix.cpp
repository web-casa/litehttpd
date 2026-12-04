/**
 * test_php_blacklist_fix.cpp - Unit tests for php_value/php_flag blacklist fix
 *
 * Verifies that PHP_INI_PERDIR settings (memory_limit, max_input_time,
 * post_max_size, upload_max_filesize, safe_mode) are ACCEPTED by
 * exec_php_value() and exec_php_flag(), while true PHP_INI_SYSTEM settings
 * (disable_functions, expose_php, allow_url_fopen, etc.) are still REJECTED.
 *
 * Validates: Requirements 1.1, 1.2, 1.3, 1.4, 1.5, 1.6, 1.7
 */
#include <gtest/gtest.h>
#include <cstring>
#include <cstdlib>

#include "mock_lsiapi.h"

extern "C" {
#include "htaccess_exec_php.h"
#include "htaccess_directive.h"
}

/* ------------------------------------------------------------------ */
/*  Helper                                                             */
/* ------------------------------------------------------------------ */

static htaccess_directive_t *make_php_dir(directive_type_t type, const char *name,
                                          const char *value)
{
    auto *d = (htaccess_directive_t *)calloc(1, sizeof(htaccess_directive_t));
    d->type = type;
    d->line_number = 1;
    d->name = name ? strdup(name) : nullptr;
    d->value = value ? strdup(value) : nullptr;
    d->next = nullptr;
    return d;
}

static void free_dir(htaccess_directive_t *d)
{
    if (!d)
        return;
    free(d->name);
    free(d->value);
    free(d);
}

/* ------------------------------------------------------------------ */
/*  Test fixture                                                       */
/* ------------------------------------------------------------------ */

class PhpBlacklistFixTest : public ::testing::Test {
  protected:
    void SetUp() override
    {
        mock_lsiapi::reset_global_state();
        session_.reset();
    }

    MockSession session_;
};

/* ------------------------------------------------------------------ */
/*  PHP_INI_PERDIR settings should be ACCEPTED (Bug fix)               */
/* ------------------------------------------------------------------ */

TEST_F(PhpBlacklistFixTest, MemoryLimitAccepted)
{
    auto *dir = make_php_dir(DIR_PHP_VALUE, "memory_limit", "256M");
    EXPECT_EQ(exec_php_value(session_.handle(), dir), LSI_OK);
    auto &records = session_.get_php_ini_records();
    ASSERT_EQ(records.size(), 1u);
    EXPECT_EQ(records[0].name, "memory_limit");
    EXPECT_EQ(records[0].value, "256M");
    EXPECT_FALSE(records[0].is_admin);
    free_dir(dir);
}

TEST_F(PhpBlacklistFixTest, MaxInputTimeAccepted)
{
    auto *dir = make_php_dir(DIR_PHP_VALUE, "max_input_time", "120");
    EXPECT_EQ(exec_php_value(session_.handle(), dir), LSI_OK);
    auto &records = session_.get_php_ini_records();
    ASSERT_EQ(records.size(), 1u);
    EXPECT_EQ(records[0].name, "max_input_time");
    EXPECT_EQ(records[0].value, "120");
    free_dir(dir);
}

TEST_F(PhpBlacklistFixTest, PostMaxSizeAccepted)
{
    auto *dir = make_php_dir(DIR_PHP_VALUE, "post_max_size", "64M");
    EXPECT_EQ(exec_php_value(session_.handle(), dir), LSI_OK);
    auto &records = session_.get_php_ini_records();
    ASSERT_EQ(records.size(), 1u);
    EXPECT_EQ(records[0].name, "post_max_size");
    free_dir(dir);
}

TEST_F(PhpBlacklistFixTest, UploadMaxFilesizeAccepted)
{
    auto *dir = make_php_dir(DIR_PHP_VALUE, "upload_max_filesize", "128M");
    EXPECT_EQ(exec_php_value(session_.handle(), dir), LSI_OK);
    auto &records = session_.get_php_ini_records();
    ASSERT_EQ(records.size(), 1u);
    EXPECT_EQ(records[0].name, "upload_max_filesize");
    free_dir(dir);
}

TEST_F(PhpBlacklistFixTest, SafeModeAccepted)
{
    auto *dir = make_php_dir(DIR_PHP_FLAG, "safe_mode", "Off");
    EXPECT_EQ(exec_php_flag(session_.handle(), dir), LSI_OK);
    auto &records = session_.get_php_ini_records();
    ASSERT_EQ(records.size(), 1u);
    EXPECT_EQ(records[0].name, "safe_mode");
    EXPECT_EQ(records[0].value, "Off");
    free_dir(dir);
}

/* ------------------------------------------------------------------ */
/*  PHP_INI_SYSTEM settings should still be REJECTED                   */
/* ------------------------------------------------------------------ */

TEST_F(PhpBlacklistFixTest, DisableFunctionsRejected)
{
    auto *dir = make_php_dir(DIR_PHP_VALUE, "disable_functions", "exec,system");
    EXPECT_EQ(exec_php_value(session_.handle(), dir), LSI_OK);
    /* Should NOT have set any PHP ini — it was silently ignored */
    EXPECT_TRUE(session_.get_php_ini_records().empty());
    free_dir(dir);
}

TEST_F(PhpBlacklistFixTest, ExposePhpRejected)
{
    auto *dir = make_php_dir(DIR_PHP_FLAG, "expose_php", "Off");
    EXPECT_EQ(exec_php_flag(session_.handle(), dir), LSI_OK);
    EXPECT_TRUE(session_.get_php_ini_records().empty());
    free_dir(dir);
}

TEST_F(PhpBlacklistFixTest, AllowUrlFopenRejected)
{
    auto *dir = make_php_dir(DIR_PHP_VALUE, "allow_url_fopen", "1");
    EXPECT_EQ(exec_php_value(session_.handle(), dir), LSI_OK);
    EXPECT_TRUE(session_.get_php_ini_records().empty());
    free_dir(dir);
}

TEST_F(PhpBlacklistFixTest, AllowUrlIncludeRejected)
{
    auto *dir = make_php_dir(DIR_PHP_VALUE, "allow_url_include", "1");
    EXPECT_EQ(exec_php_value(session_.handle(), dir), LSI_OK);
    EXPECT_TRUE(session_.get_php_ini_records().empty());
    free_dir(dir);
}

TEST_F(PhpBlacklistFixTest, OpenBasedirRejected)
{
    auto *dir = make_php_dir(DIR_PHP_VALUE, "open_basedir", "/tmp");
    EXPECT_EQ(exec_php_value(session_.handle(), dir), LSI_OK);
    EXPECT_TRUE(session_.get_php_ini_records().empty());
    free_dir(dir);
}

TEST_F(PhpBlacklistFixTest, EngineRejected)
{
    auto *dir = make_php_dir(DIR_PHP_FLAG, "engine", "Off");
    EXPECT_EQ(exec_php_flag(session_.handle(), dir), LSI_OK);
    EXPECT_TRUE(session_.get_php_ini_records().empty());
    free_dir(dir);
}

TEST_F(PhpBlacklistFixTest, DisableClassesRejected)
{
    auto *dir = make_php_dir(DIR_PHP_VALUE, "disable_classes", "SomeClass");
    EXPECT_EQ(exec_php_value(session_.handle(), dir), LSI_OK);
    EXPECT_TRUE(session_.get_php_ini_records().empty());
    free_dir(dir);
}

/* ------------------------------------------------------------------ */
/*  php_admin_value/php_admin_flag BLOCKED from .htaccess (security)   */
/* ------------------------------------------------------------------ */

TEST_F(PhpBlacklistFixTest, AdminValueBlockedFromHtaccess)
{
    auto *dir = make_php_dir(DIR_PHP_ADMIN_VALUE, "disable_functions", "exec");
    EXPECT_EQ(exec_php_admin_value(session_.handle(), dir), LSI_OK);
    /* php_admin_value silently ignored in .htaccess — prevents override
     * of disable_functions, open_basedir, etc. */
    EXPECT_TRUE(session_.get_php_ini_records().empty());
    free_dir(dir);
}

#include <fstream>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

TEST_F(PhpBlacklistFixTest, AutoPrependConfinedPhpSandbox)
{
    char tmpl[] = "/tmp/lht_php_waf_XXXXXX";
    char *root_c = mkdtemp(tmpl);
    ASSERT_NE(root_c, nullptr);
    std::string root(root_c);
    ASSERT_EQ(chmod(root.c_str(), 0755), 0);

    std::string waf_php = root + "/wordfence-waf.php";
    {
        std::ofstream f(waf_php);
        f << "<?php // waf\n";
    }
    ASSERT_EQ(chmod(waf_php.c_str(), 0644), 0);

    std::string upload_jpg = root + "/avatar.jpg";
    {
        std::ofstream f(upload_jpg);
        f << "<?php echo 'polyglot';\n";
    }
    std::string sym_poly = root + "/poly_link.php";
    ASSERT_EQ(symlink(upload_jpg.c_str(), sym_poly.c_str()), 0);

    std::string outside_php = std::string("/tmp/lht_outside_") + std::to_string(getpid()) + ".php";
    {
        std::ofstream f(outside_php);
        f << "<?php // outside\n";
    }
    ASSERT_EQ(chmod(outside_php.c_str(), 0644), 0);
    std::string sym_escape = root + "/escape_link.php";
    ASSERT_EQ(symlink(outside_php.c_str(), sym_escape.c_str()), 0);

    std::string world_php = root + "/world_writable.php";
    {
        std::ofstream f(world_php);
        f << "<?php // writable\n";
    }
    ASSERT_EQ(chmod(world_php.c_str(), 0666), 0);

    /* 1. Wordfence single-quoted absolute path inside doc_root -> ACCEPTED (unquoted!) */
    {
        session_.reset();
        session_.set_doc_root(root);
        std::string sq_val = "'" + waf_php + "'";
        auto *dir = make_php_dir(DIR_PHP_VALUE, "auto_prepend_file", sq_val.c_str());
        EXPECT_EQ(exec_php_value(session_.handle(), dir), LSI_OK);
        ASSERT_EQ(session_.get_php_ini_records().size(), 1u);
        char real_waf[4096];
        ASSERT_NE(realpath(waf_php.c_str(), real_waf), nullptr);
        EXPECT_EQ(session_.get_php_ini_records()[0].name, "auto_prepend_file");
        EXPECT_EQ(session_.get_php_ini_records()[0].value, std::string(real_waf));
        free_dir(dir);
    }

    /* 2. Relative .php inside doc_root & "none" clear -> ACCEPTED */
    {
        session_.reset();
        session_.set_doc_root(root);
        auto *d1 = make_php_dir(DIR_PHP_VALUE, "auto_append_file", "wordfence-waf.php");
        EXPECT_EQ(exec_php_value(session_.handle(), d1), LSI_OK);
        ASSERT_EQ(session_.get_php_ini_records().size(), 1u);
        free_dir(d1);

        session_.reset();
        session_.set_doc_root(root);
        auto *d2 = make_php_dir(DIR_PHP_VALUE, "auto_prepend_file", "none");
        EXPECT_EQ(exec_php_value(session_.handle(), d2), LSI_OK);
        ASSERT_EQ(session_.get_php_ini_records().size(), 1u);
        EXPECT_EQ(session_.get_php_ini_records()[0].value, "none");
        free_dir(d2);
    }

    /* 3. Outside path, symlink escape, symlink to .jpg polyglot, world-writable, stream wrapper ->
     * REJECTED */
    const std::vector<std::string> bad_vals = {
        outside_php,
        sym_escape,
        sym_poly,
        upload_jpg,
        world_php,
        "php://filter/convert.base64-encode/resource=wordfence-waf.php",
        "phar://" + waf_php,
        "../" + waf_php,
    };
    for (const auto &bad : bad_vals) {
        session_.reset();
        session_.set_doc_root(root);
        auto *dir = make_php_dir(DIR_PHP_VALUE, "auto_prepend_file", bad.c_str());
        EXPECT_EQ(exec_php_value(session_.handle(), dir), LSI_ERROR);
        EXPECT_TRUE(session_.get_php_ini_records().empty()) << "Should reject: " << bad;
        free_dir(dir);
    }

    unlink(outside_php.c_str());
    std::string rm_cmd = "rm -rf '" + root + "'";
    (void)system(rm_cmd.c_str());
}
