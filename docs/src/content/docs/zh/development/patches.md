---
title: OLS 补丁
description: 用于启用高级功能的可选 OpenLiteSpeed 补丁
---

这些补丁是 LiteHTTPD-Full 与 LiteHTTPD-Thin 的区别所在。LiteHTTPD 可直接与原生 OLS 配合使用（Thin 版本已内置 PCRE2 `RewriteRule` 执行引擎与模块侧 `Options -Indexes` 403 拦截），而这 3 个补丁启用了 Full 版本的额外引擎能力。

## 补丁概览

| 补丁 | 功能 | 用途 |
|-------|---------|-------------|
| 0001 | PHPConfig LSIAPI 与 ABI 握手 | 逐请求 `php_value`/`php_flag` 传递给 `lsphp`、`set_req_header`、`litehttpd_get_abi_info()` |
| 0002 | RewriteRule LSIAPI | OLS 原生 `RewriteEngine` 快路径与 `RewriteBase` 覆盖 |
| 0003 | readApacheConf | 启动时进程内自动转换 Apache 配置 |

> **已移除历史补丁 0004**：`0004-autoindex-403.patch` 已废弃。`Options -Indexes` 返回 403 Forbidden 已由 `litehttpd_htaccess.so` 在模块侧统一实现，无论 Thin（原版 OLS）还是 Full 版本均生效，且完整支持 `AllowOverride Indexes`、目录继承与 `<If>`。

## 补丁 0001：PHPConfig LSIAPI 扩展

向 `lsi_api_t` 添加 PHP 配置的函数指针：

```c
int (*set_php_config_value)(session, name, value, type);
int (*set_php_config_flag)(session, name, int_value, type);
int (*get_php_config)(session, name, buf, buf_len);
int (*set_req_header)(session, name, name_len, value, value_len, op);
```

**修改的文件**：`include/ls.h`, `src/lsiapi/lsiapilib.cpp`

没有此补丁时，`php_value` 和 `php_flag` 指令会被解析但无法传递给 lsphp。

## 补丁 0002：RewriteRule LSIAPI 扩展

向模块添加重写引擎访问接口：

```c
void *(*parse_rewrite_rules)(rules_text, text_len);
int (*exec_rewrite_rules)(session, handle, base, base_len);
void (*free_rewrite_rules)(handle);
```

同时向 `RewriteEngine` 类添加 `getStatusCode()` 公共访问器。

**修改的文件**：`include/ls.h`, `src/http/rewriteengine.h`, `src/lsiapi/lsiapilib.cpp`

没有此补丁时，RewriteRule 指令会被解析但不会执行。模块将回退到 OLS 原生的 `RewriteFile .htaccess` 处理方式。

## 补丁 0003：readApacheConf 启动钩子

向 OLS plainconf 添加 `readApacheConf` 指令，将 Apache 配置解析器直接嵌入 OLS 进程（进程内执行，非 fork/exec）：

```
readApacheConf /etc/httpd/conf/httpd.conf portmap=80:8088,443:8443
```

confconv 解析器源代码作为 Source5-9 打包在 RPM 中，编译进 OLS 二进制文件。

**修改的文件**：`src/main/CMakeLists.txt`, `src/main/plainconf.cpp`

## 应用补丁

全部 3 个补丁已在 `openlitespeed-litehttpd` RPM 二进制中预先应用并验证（OLS 1.9.5）。手动构建方式：

```bash
cd /path/to/openlitespeed-1.9.5
cp /path/to/litehttpd/tools/apacheconf_parser.{c,h} \
   /path/to/litehttpd/tools/ols_config_writer.{c,h} src/main/
patch -p1 < /path/to/litehttpd/patches/0001-lsiapi-phpconfig.patch
patch -p1 < /path/to/litehttpd/patches/0002-lsiapi-rewrite.patch
patch -p1 < /path/to/litehttpd/patches/0003-readapacheconf.patch
bash build.sh
```

## ABI 兼容性

所有补丁都在现有结构的末尾追加 -- 从不修改已有的字段偏移。这确保：
- 使用打补丁头文件编译的模块可与打补丁的 OLS 配合使用
- 原生 OLS 模块继续正常工作（新字段只是未被使用）
- 模块在运行时通过版本化 `litehttpd_get_abi_info()` 握手校验 magic、版本、`sizeof(lsi_api_t)` 与特性位图
