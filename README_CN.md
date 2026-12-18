# LiteHTTPD — OpenLiteSpeed 的 Apache .htaccess 兼容模块

[English](README.md)

> **RPM 仓库**: [rpms.litehttpd.com](https://rpms.litehttpd.com/) · **文档**: [docs.litehttpd.com](https://docs.litehttpd.com/) · **源代码**: [GitHub](https://github.com/web-casa/litehttpd)

为 OpenLiteSpeed 提供完整的 Apache .htaccess 兼容支持。**132 种指令类型**（经真实 Apache 2.4 差分记分板 [COMPATIBILITY_SCOREBOARD.md](COMPATIBILITY_SCOREBOARD.md) 持续验证），内置纯 `std` Rust RFC 9421 Web Bot Auth + 官方爬虫 CIDR 身份核验 + 可编程 `BOT_SCORE`、Ed25519 `.htaccess` 策略签名校验与 LKG 原子热更新、目录级 `AIPolicy` + `AIPolicyVerify`、离线策略模拟器 `litehttpd-explain`、原生 5 维人机防御 + 纯 `std` Rust ALTCHA v1 引擎，100% WordPress 兼容，静态文件性能比 Apache 快 2.5 倍。

## 快速安装

```bash
# EL 8/9/10 — 一条命令
curl -s https://rpms.litehttpd.com/setup.sh | bash
dnf install openlitespeed-litehttpd
```

RPM 包含：基于 OLS 1.9.6 的打补丁二进制（含 `lsquic v4.12.1`、`workerUser lswrkr`、可选 `workerVault`、静态链接 `zstd 1.6.0`、`libmodsecurity 3.0.18`、`PCRE2 10.50`、`zlib 1.4`、`libxml2 2.15.4`）+ 静态链接 Rust `litehttpd-core`（ABI v6）的 `litehttpd_htaccess.so` + `litehttpd-policy` + `litehttpd-update-verified-bots` + `litehttpd-explain` + `litehttpd-confconv` + `litehttpd-firewalld` + `litehttpd-audit` + 自动配置。浏览安装包请访问 [rpms.litehttpd.com](https://rpms.litehttpd.com/)。

## 功能特性

- **132 种 .htaccess 指令类型（真 Apache 2.4 差分认证）** — Header（`set`/`always`/`append`/`merge`/`add`/`unset`/`edit`/`edit*`）、Redirect（`Redirect`/`RedirectPermanent`/`RedirectTemp`/`RedirectMatch`，含查询串保留）、RewriteRule/RewriteCond（含 `[QSD]`、`[QSA]`、`[E=verifycaptcha]`）、SetEnv、Expires、php_value/php_flag、Options（含 `-Indexes` / `-FollowSymLinks`）、`Require expr`/`not expr`、`<RequireNone>`/`<RequireAll>`/`<RequireAny>`、`AuthGroupFile` + `Require group`、加固版 AuthType Basic（bcrypt cost 上限 + 正向 HMAC 缓存 + `HTACCESS_VHROOT`/`LITEHTTPD_AUTH_ALLOWED_DIRS` 路径边界）、DirectoryIndex、FilesMatch、ESI、5 维 BotChallenge + ALTCHA v1、RateLimit（`action=challenge|ban`）、RFC 9421 `VerifiedBot` + `BOT_SCORE`、目录级 `AIPolicy` + `AIPolicyVerify`（`Content-Signal` + RSL `Link` + `402`/`403`/PoW）、LSCache、ModSecurity 桥接等；完整实测见 [COMPATIBILITY_SCOREBOARD.md](COMPATIBILITY_SCOREBOARD.md)
- **RFC 9421 Web Bot Auth、官方爬虫 CIDR 与可编程 `BOT_SCORE`** — 纯 `std` Rust RFC 8941/9421 Ed25519 验签（强制 `Signature-Agent` 绑定、`strict`/`compat` 双模式、可选 `LHTvb4` 共享内存防重放）+ 每爬虫独立合并 IPv4/IPv6 CIDR 信任包（`/etc/litehttpd/verified-bots.conf`，配 `litehttpd-update-verified-bots` 零重定向供应链同步）、右向左多跳 `LITEHTTPD_TRUSTED_PROXIES` 剥离、7 个防篡改 `VERIFIED_BOT*`/`BOT_SCORE*` 环境变量及 `AIPolicyVerify` 防伪造联动（详见 [docs/verified-bot-auth.md](docs/verified-bot-auth.md)）
- **Ed25519 策略签名完整性与 LKG 原子热更新（`litehttpd-policy`）** — 纯 `std` Rust RFC 8032 PureEd25519 签名验证（`LHTSIG-V1` 强绑定 `domain` + `scope` + 单调 `version` + `expires` + `sha256`，零 OpenSSL/BoringSSL 依赖）、可选只读 Manifest 防双删与防回滚，以及 `LITEHTTPD_ON_POLICY_ERROR=last-known-good` 在被篡改或语法错误时无缝回退保留上一份已验证策略（详见 [docs/policy-integrity.md](docs/policy-integrity.md)）
- **目录级 `AIPolicy`（声明 + 运行时执行一体化）** — 按目录配置 `AIPolicy search=allow ai-train=payment ai-input=challenge`、`AIPolicySignal On`、`AIPolicyLicense /licenses/rsl.xml`、`AIPolicyExempt` 与 `AIPolicyBot`：早阶段向 `<If>`/`Require expr` 导出 `AI_BOT_CATEGORY`/`AI_BOT_NAME`/`AI_POLICY_ACTION`，自动发送三态 `Content-Signal` + 无损去重 RSL `Link` + `Vary: User-Agent`，并强制执行 `402 Payment Required`、`403` 或隔离三态 `BotChallenge` PoW（详见 [docs/ai-policy.md](docs/ai-policy.md)）
- **离线策略模拟器与 CI 断言门禁（`litehttpd-explain`）** — 与 `litehttpd_htaccess.so` 共享同一 `litehttpd_core_objs` 对象库（零 OLS 进程、零 SHM/网络），输出 10 阶段逐条执行追踪（`--format text|json`，含 `--ua`、`AIPolicy` 与 `--policy-signing` 签名诊断），支持 `AllowOverride`/`AllowOverrideList` 模拟、`--auth-env`/`--auth-file` 凭据脱敏、默认拒绝 root 运行、`--expect-status`/`--expect-header`/`--expect-location`/`--expect-uri` CI 断言与 `litehttpd-audit explain` 透传
- **纯 `std` Rust 安全核心（`litehttpd-core` ABI v6）** — 零外部 crate、静态链接进 `litehttpd_htaccess.so`（`catch_unwind` FFI 隔离），驱动 RFC 9421 Web Bot Auth + CIDR 匹配、SHA-512 + PureEd25519 验签、`AIPolicy` 确定性 O(N) 分类与安全格式化、统一密码学与 Basic Auth/`$apr1$`/`{SHA}`、BotChallenge 解析与安全渲染、ALTCHA v1、引号感知 ESI 流式状态机、动态 ESI 有界增量 HTTP/1.1 + RFC 9112 Chunked 解析器与单趟 `ap_expr` 词法/AST 解析器
- **零侵入安全可观测性** — Master-`mmap` `0640` 无锁原子 SHM 指标页（`/run/litehttpd/metrics.shm`，`fork()` 前立即 `close(fd)`，支持 `feature_flags` 滚动升级与 Cacheline 6/7 扩展）、`litehttpd-firewalld metrics [--prometheus|--json]` CLI 与默认关闭的纯数字回环 HTTP `/metrics` Exporter（绝不暴露 IP 列表）
- **原生 5 维人机防御与纯 `std` Rust ALTCHA v1** — `BotChallengeMode on-demand`、`RateLimit action=challenge|ban`、可选 `BotChallengeFailLimit`、`BotChallengeConnLimit`、`BruteForceAction challenge|challenge-drop`、`BotChallengePreset`、`BotChallengeEscalate firewall`、`BotChallengeDebugHeader`，以及零 CDN 的 SHA-256 `BotChallengeProvider altcha`
- **Rust 签名、运维与迁移工具链** — `litehttpd-policy`（Ed25519 `keygen`/`sign`/`verify`/`manifest-gen`/`inspect` + RFC 9421 `bot-*` + `vault-touch-stamp`）、`litehttpd-firewalld`（管理员分级 IPv4/IPv6 CIDR 与单 IP `ban`/`unban`/`flush`、防重叠与保护网段护栏、`status [--source <src>] [--json]`、`metrics [--prometheus|--json]`）与 `litehttpd-audit [--format text|json|sarif] [--strict]`（只读 132 指令 `.htaccess` 容器结构栈、真实 `ap_expr`、`LHT-AI-001`、配置边界、安全提示审计与 `explain` 子命令）
- **If/ElseIf/Else** 条件块与 **`Require [not] expr`** + 完整 **ap_expr** 表达式引擎
- **RewriteOptions** inherit/IgnoreInherit（`RewriteMap` 出于安全防御在 `.htaccess` 模块引擎中禁用，请改用 OLS 原生 vhost 配置）
- **IPv4/IPv6 CIDR** 访问控制，支持 `::ffff:` 映射解包、`Require ip`/`Require not ip`、`Require group` 与 `<RequireNone>`
- **AllowOverride ∪ AllowOverrideList** 分类与逐指令治理过滤（AuthConfig、FileInfo、Indexes、Limit、Options + 最多 64 项精确指令白名单及防 fail-open 容器保护）
- **readApacheConf**：OLS 二进制内嵌 Apache 配置解析器（类似 CyberPanel/LSWS）
- **litehttpd-confconv**：Apache httpd.conf 到 OLS 配置转换器（65+ 指令）
- **热重载**：.htaccess 修改即时生效，无需重启
- **目录层叠**：逐目录 .htaccess，支持父子继承

## 版本对比

| | LiteHTTPD-Full | LiteHTTPD-Thin |
|-|----------------|---------------|
| **安装方式** | `dnf install openlitespeed-litehttpd`（OLS 1.9.6） | 将 `.so` 复制到原版 OLS |
| **指令数** | 132 个指令类型（含 OLS 原生 RewriteEngine、逐请求 `php_value`、`readApacheConf`、`workerUser lswrkr` 与可选 `workerVault`） | 132 个指令类型（内置 PCRE2 引擎执行 `RewriteRule`，模块直接执行 `Options -Indexes`、`VerifiedBot`、`AIPolicy` 与 Ed25519 策略签名；`php_value` 降级） |
| **适用场景** | 生产环境、完整 Apache 迁移 | 快速评估、Docker |

## 性能

基准测试：Linode 4C/8G，AlmaLinux 9，WordPress，PHP 8.3

| 指标 | Apache 2.4 | OLS-Full | 原版 OLS |
|------|-----------|----------|----------|
| 静态文件 RPS | 23,909 | **58,891** | 63,140 |
| PHP RPS | 274 | **292** | 258 |
| .htaccess 功能 | 10/10 | **10/10** | 6/10 |
| 服务器 RSS | 618 MB | **449 MB** | 320 MB |

WordPress 插件兼容性：**9/9 与 Apache 结果一致**（Wordfence、Yoast SEO、W3 Total Cache、WP Super Cache、All In One Security、Redirection、WPS Hide Login、Disable XML-RPC、iThemes Security、HTTP Headers）。

## 与 CyberPanel .htaccess 模块对比

LiteHTTPD 支持 **132 种指令类型**，CyberPanel 约 29 种。CyberPanel 的所有功能均已覆盖，并提供更多能力，包括 RewriteRule 执行、If/ElseIf/Else 条件块、ap_expr 引擎、Require expr / `<RequireNone>` / `AuthGroupFile` / `AllowOverrideList`、RFC 9421 `VerifiedBot` + `BOT_SCORE`、目录级 `AIPolicy` + `AIPolicyVerify`、Ed25519 `.htaccess` 签名完整性与 LKG 热更新、AuthType Basic、Options、ESI、BotChallenge、RateLimit、ModSecurity 桥接、`readApacheConf` 与离线模拟器 `litehttpd-explain`。

## OLS 补丁

3 个补丁扩展 OpenLiteSpeed 1.9.6 以实现完整功能（`Options -Indexes` 返回 403 已由 `litehttpd_htaccess.so` 在模块侧直接执行，无论原版还是补丁版 OLS 均生效）：

| 补丁 | 功能 |
|------|------|
| 0001 | 逐请求 PHPConfig LSIAPI（`php_value`/`php_flag` 传递给 lsphp）、`set_req_header` 与版本化 ABI 握手 |
| 0002 | RewriteRule 引擎（parse/exec/free、`RewriteBase` 覆盖、`discardpath` 别名及传参 `depth=1000, inVhRoot=1` 无条件阻断 `RewriteFile`） |
| 0003 | 内嵌 Apache 配置解析器（`readApacheConf`） |

## 从源码构建

```bash
cmake -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j$(nproc)
# 输出：build/litehttpd_htaccess.so + build/litehttpd-confconv + build/litehttpd-explain
```

## 测试

包含 1,313+ C/C++ 测试（CTest）、105+ 纯 `std` Rust 单元/变异模糊/UDS 集成测试、6 路跨语言 Clang libFuzzer 套件（`-DBUILD_FUZZING=ON`）以及真实 Apache 2.4 vs OLS 差分一致性套件（`tests/e2e/compare/conformance.py`，51 用例，详见 [COMPATIBILITY_SCOREBOARD.md](COMPATIBILITY_SCOREBOARD.md)）：

```bash
cmake -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build -j$(nproc)
ctest --test-dir build --output-on-failure -j$(nproc)
```

## 项目

LiteHTTPD 是 [Web.Casa](https://web.casa) 的子项目，Web.Casa 是一个 AI 原生开源服务器控制面板。

关联项目：**[LLStack v2.0](https://www.llstack.com/)** — 面向 Enterprise Linux 9/10、原生基于 LiteHTTPD 构建的安全优先开源服务器管理面板（纯 Go 零 `sudo` 权限分离、SELinux Enforcing、内置 `.htaccess` 审计与 LSCache、ALTCHA PoW 与 26 个原生 MCP 调度工具）。

## 许可证

GNU General Public License v3.0 — 详见 [LICENSE](LICENSE)。
