---
title: 版本说明
description: LiteHTTPD-Thin 与 LiteHTTPD-Full 的区别和选择
---

LiteHTTPD 提供两个版本，均为免费开源。

## 版本对比

| | LiteHTTPD-Thin | LiteHTTPD-Full |
|-|---------------|----------------|
| **组成** | 仅 `litehttpd_htaccess.so` 模块 | 模块 + 打补丁的 OpenLiteSpeed |
| **安装目标** | 原生（未修改的）OLS | 通过 rpms.litehttpd.com 一键安装 |
| **安装时间** | 1 分钟（复制 .so） | 约 1 分钟（RPM 仓库安装） |
| **OLS 二进制** | 不变 | 替换为打补丁版本（模块已内置） |

## 功能对比

| 功能 | LiteHTTPD-Thin | LiteHTTPD-Full |
|------|---------------|----------------|
| Header set/unset/append/merge/add/edit | 支持 | 支持 |
| Require all/ip/env, Order/Allow/Deny | 支持 | 支持 |
| AuthType Basic + AuthUserFile | 支持 | 支持 |
| FilesMatch, Files, Limit/LimitExcept | 支持 | 支持 |
| If/ElseIf/Else 条件块 | 支持 | 支持 |
| Redirect, RedirectMatch | 支持 | 支持 |
| ErrorDocument | 支持 | 支持 |
| ExpiresActive/ExpiresByType/ExpiresDefault | 支持 | 支持 |
| AddType/ForceType/AddCharset | 支持 | 支持 |
| SetEnv/SetEnvIf/BrowserMatch | 支持 | 支持 |
| DirectoryIndex | 支持 | 支持 |
| LSBruteForceProtection | 支持 | 支持 |
| Options -Indexes（返回 403） | 支持（模块执行） | 支持（模块执行） |
| **RewriteRule 执行** | 内置 PCRE2 引擎执行 | **OLS 原生 RewriteEngine 快路径** |
| **php_value / php_flag** | 环境变量降级 | **逐请求 PHPConfig 传递给 lsphp** |
| **Apache 配置自动转换** | 手动（`litehttpd-confconv`） | **启动时自动（`readApacheConf`）** |

## 如何选择

### LiteHTTPD-Thin

适用于：
- 为原生 OLS 添加安全头、ACL、缓存、`Options -Indexes` 与内置 PCRE2 `RewriteRule` 执行
- 快速评估，无需重新编译 OLS
- 使用官方 OLS 镜像的 Docker/容器环境
- 无法修改 OLS 二进制文件的托管服务商

局限性：
- `php_value` 和 `php_flag` 仅回退为请求环境变量，无法通过 OLS `PHPConfig` 逐请求直传 `lsphp`。
- 不支持 `readApacheConf`（可使用独立 `litehttpd-confconv` 命令行工具）。

### LiteHTTPD-Full

适用于：
- 完整的 Apache 到 OLS 迁移，90%+ 兼容性
- 需要 OLS 原生 `RewriteEngine` 与目录级 `php_value`/`php_flag` 的站点
- 替代 Apache 或 LSWS Enterprise 的生产环境（基于 OLS 1.9.5，内置静态 `zstd 1.5.7` 与 `libmodsecurity 3.0.17`）

包含 3 个应用到 OLS 1.9.5 源码的补丁（`Options -Indexes` 403 已由 `litehttpd_htaccess.so` 在两个版本统一执行）：
- **Patch 0001**（PHPConfig 与 ABI）：通过 LSIAPI 启用逐请求 `php_value`/`php_flag`、`set_req_header` 与版本化 `litehttpd_get_abi_info()` 握手
- **Patch 0002**（Rewrite）：启用 OLS 原生 `RewriteEngine` 执行与 `RewriteBase` 覆盖
- **Patch 0003**（readApacheConf）：OLS 启动时进程内自动转换 Apache `httpd.conf`

## 安装

### LiteHTTPD-Thin

```bash
cp litehttpd_htaccess.so /usr/local/lsws/modules/
echo 'module litehttpd_htaccess { ls_enabled 1 }' >> /usr/local/lsws/conf/httpd_config.conf
/usr/local/lsws/bin/lswsctrl restart
```

### LiteHTTPD-Full（RPM 仓库 -- 推荐）

```bash
# 添加仓库并安装（打补丁的 OLS + 内置模块）
curl -s https://rpms.litehttpd.com/setup.sh | bash
dnf install openlitespeed-litehttpd
systemctl restart lsws
```

### LiteHTTPD-Full (从源码)

参见[从源码构建](/zh/development/building/)和[补丁说明](/zh/development/patches/)。
