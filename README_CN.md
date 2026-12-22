# LiteHTTPD — OpenLiteSpeed 的 Apache .htaccess 兼容模块

[English](README.md)

> **RPM 仓库**: [rpms.litehttpd.com](https://rpms.litehttpd.com/) · **文档**: [docs.litehttpd.com](https://docs.litehttpd.com/) · **源代码**: [GitHub](https://github.com/web-casa/litehttpd)

为 OpenLiteSpeed 提供完整的 Apache `.htaccess` 兼容支持。**`v3.4.3`** 恢复 `lsiapi_shim.c` 三级 `lsi_session_remove_req_header()` 分发以修复原版未打补丁 OLS 上的 `RequestHeader unset` 回归（同时保留打补丁 OLS 1.9.6+ 的 `LSI_HEADEROP_DELETE` 与 `EdgeAuth` `403` fail-closed，经 `AbiHandshakeTest` 与 `HDR-05` 76/76 差分验证），修复 GCC 13/14 与 9 个 Clang libFuzzer 目标链接，对齐 Go 管理面 2-vCPU `-race` 测试并发上限，并将全部 7 个 GitHub Actions 工作流升级至原生 `node24`；延续 **`v3.4.2`** 修复真实 OpenLiteSpeed 1.9.6 上游 `set_resp_header()` 枚举错位导致的多行 `Set-Cookie`/`Link` 合并问题，合入并加固 6 项 Apache `.htaccess` 兼容与 fail-open 修复（`Header edit` 逐行多 Cookie 编辑、引号反转义与 `RequestHeader env=`/`%{VAR}e`、`Allow/Deny from env=`/前缀 IP/点分掩码与 Apache 默认 `Order Deny,Allow`、行尾 `\` 折行续行、父子 `.htaccess` 同文件兄弟不互相覆盖、`Redirect` RFC 3986 重编码与 `Expires` `week`/可选 `plus`/`now`），并开启 CodeQL C/C++ + Go `security-extended` 扫描（0 条 Open 告警）；延续 **`v3.4.1`** 全栈安全加固与 **137 种 `DIR_*` 指令类型**（新增 `EsiRequireResponseHeader` 与 `EsiIncludeAllowPrefix`，0 缺口）以及 **`v3.4.0`** 的 **Rust FFI ABI v7**、纯标准库 **RFC 6238/4226 TOTP 2FA**（零依赖 SVG QR 二维码、恢复码、`reset-totp` CLI）、**Schema v2 多管理员 RBAC**（`admin`/`operator`/`viewer` + `site_scope_mode`）、**活跃会话管理与即时吊销**、**原生边缘鉴权**（`EdgeApiKey`/`EdgeApiKeyHeader`/`EdgeJwtVerify`、LSCache 隔离、SHM v4 `LHTak4` 按 Key 限流、Metrics SHM `CL10`）、**`BotChallengePreset wp-dynamic`**、**`litehttpd-audit --ols-config` 规则 `LHT-OLS-006`**、**`litehttpd-explain` Apache 2.4 有意差异注释与离线边缘鉴权模拟**、**8 种 DNS-01 驱动** 及 **135 路由 OpenAPI 3.1.0**。同时延续 **`v3.3.0`** Proxy Gateway Pro / `.rtreport` / Prometheus / 告警中心 / DNSPod & Route53 / OCSP / 动态白名单、**`v3.2.0`** ACME DNS-01 通配符证书 / 三路 TLS/PQC 审计 / MCP 工具链、**`v3.1.0`** 原生 `lsi_confparser_t` 与 **Paper Grid** 工作台，以及 **`v3.0.0`** 零拷贝 `dir_plan_t` 热路径引擎。默认启用 **TLS 1.3 & HTTP/3 抗量子混合密钥交换（`X25519MLKEM768`）**，经 **76/76** 真实 Apache 2.4 差分记分板 [COMPATIBILITY_SCOREBOARD.md](COMPATIBILITY_SCOREBOARD.md) 持续验证。

## 快速安装

```bash
# EL 8/9/10 — 一条命令
curl -s https://rpms.litehttpd.com/setup.sh | bash
dnf install openlitespeed-litehttpd
```

RPM 包含：基于 OLS 1.9.6 的打补丁二进制（含 `lsquic v4.12.1`、`workerUser lswrkr`、可选 `workerVault`、静态链接 `zstd 1.6.0`、`libmodsecurity 3.0.18`、`PCRE2 10.50`、`zlib 1.4`、`libxml2 2.15.4`）+ 静态链接 Rust `litehttpd-core`（ABI v7）的 `litehttpd_htaccess.so` + `litehttpd-policy` + `litehttpd-update-verified-bots` + `litehttpd-explain` + `litehttpd-confconv` + `litehttpd-firewalld` + `litehttpd-audit` + 自动配置。浏览安装包请访问 [rpms.litehttpd.com](https://rpms.litehttpd.com/)。

### 可选独立零 PHP 控制面板（`litehttpd-admin`，v3.4.3）

```bash
# EL 8/9/10
sudo dnf install -y litehttpd-admin

# Debian 13 / Ubuntu 26.04
sudo apt install -y litehttpd-admin

# 接管旧版 7080 端口（随时可通过 --revert 回退）、启动并获取一次性初始化令牌
sudo litehttpd-admin takeover-7080
sudo systemctl enable --now litehttpd-admin
sudo litehttpd-admin setup-token
```

详见 [litehttpd-admin 使用指南](https://docs.litehttpd.com/zh/ols/admin-panel/)。

## 功能特性

- **`v3.4.3` 原版 OLS `RequestHeader unset` 回归修复、CI/Fuzz 链接与原生 Node 24 工作流** — 在 `src/lsiapi_shim.c` 中恢复三级 `lsi_session_remove_req_header()` 分发：原版未打补丁 OLS 将 `HTTP_<NAME>` 覆写为 `""`（修复 `v3.4.1`/`v3.4.2` 对 PHP/LSAPI 后端 `!HTTP_*` 失效的回归），旧版打补丁 OLS 回退至 `LSI_HEADEROP_SET("", 0)` + `HTTP_<NAME>=""`，而打补丁 OLS 1.9.6+（`LITEHTTPD_FEAT_REQ_HEADER_DELETE`）继续使用 `LSI_HEADEROP_DELETE`（保留 `EdgeAuth` `403` fail-closed 语义），通过 `AbiHandshakeTest` 与真实 Apache 2.4 差分（`HDR-05`，76/76 全通过）验证；同时修复 `test_track_b_security.cpp` 的 GCC 13/14 链接、`tests/fuzz/CMakeLists.txt` 缺失的 `src/htaccess_client_ip.c`（恢复全部 9 个 libFuzzer 目标），将 `TestSetupTokenPersistenceLockoutAndConsume` 并发度对齐至 `MaxAuthOpPBKDF2InFlight`（消除 2-vCPU `-race` 抖动），并将全部 7 个 GitHub Actions 工作流升级至原生 `node24`。
- **`v3.4.2` Apache `.htaccess` 兼容修复、真实 OLS 1.9.6 多行响应头修复与 CodeQL 加固** — 修正 `lsiapi_shim.c` 中上游 OpenLiteSpeed 1.9.6 `set_resp_header()` 枚举错位（`ADD=0`、`APPEND=2`），确保原版与打补丁 OLS 下的多条 `Set-Cookie`/`Link` 均保持独立响应头行；支持 `Header edit` 逐行多 Cookie 编辑、引号 `\"`/`\\` 反转义与打印机 round-trip、`RequestHeader env=[!]VAR` 与 `%{VAR}e`、不支持的 `expr=` 条件 fail-closed 拒绝（同步 `litehttpd-audit` `LHT-HDR-001`）；支持 `Allow/Deny from env=[!]VAR`、不完整 IPv4 前缀与点分掩码及 Apache 默认 `Order Deny,Allow`；支持行尾 `\` 折行续行、父子 `.htaccess` 合并确定性同文件兄弟保留、`Redirect`/`RedirectMatch` RFC 3986 百分号重编码与 `#fragment?query` 修复、`Expires` `week(s)`/可选 `plus`/`now`；同步加固 `litehttpd-confconv`（`O_NOFOLLOW`+`0644`）、Go `litehttpd-admin` `/\` 跳转防护与流式 HMAC，并开启 CodeQL C/C++ + Go `security-extended` 扫描（0 条 Open 告警）。
- **`v3.4.1` 全栈安全加固与 137 条指令** — 覆盖 OLS `0001` 补丁、C11 引擎、纯 `std` Rust（`litehttpd-core`/`litehttpd-policy`/`litehttpd-firewalld`）、Go `litehttpd-admin`、打包/systemd 与 CI/CD：新增 `EsiRequireResponseHeader` 与 `EsiIncludeAllowPrefix`（`135 -> 137` 种 `DIR_*`，0 缺口）及 `esi-subreq-v2` HMAC 客户端 IP 绑定；`EdgeAuth` 原始 `HttpReq` 头剥离（未打补丁 OLS 严格 `403` fail-closed）；`LITEHTTPD_` 环境变量黑名单；SipHash-2-4 SHM v4；`EdgeJwtVerify hs256:file:` 默认仅限 `/etc/litehttpd`；`litehttpd-firewalld` 管理员保留 UDS 槽位、慢速超时与绝对路径 `nft`/`iptables`；Go 管理面多租户 RBAC 守护、`BundleV1` 相对子路径围堵、UDS/IMDS SSRF 拦截、分离 PBKDF2 信号量与 fail-closed `tokens.json`；`postinst` `runuser` 降权与 `umask 077`；严格 HTTPS + 单主钥 GPG 指纹钉扎 `setup-repo.sh --dry-run`；`scripts/security-guard.sh`、`SECURITY.md` 与 `AGENTS.md` §7。
- **`v3.4.0` TOTP 2FA、多管理员 RBAC、原生边缘鉴权、`wp-dynamic`、`LHT-OLS-006` 与 8 种 DNS-01 驱动** — 指令集扩展至 **135 种 `DIR_*` 指令**（0 缺口），升级 **Rust FFI ABI v7**。新增纯标准库 Go RFC 6238/4226 TOTP 2FA（零依赖 SVG QR 二维码、8×80 位一次性恢复码、独立 `auth_totp.key` AES-256-GCM 金库、`litehttpd-admin reset-totp` CLI）；Schema v2 多管理员 RBAC（`admin`/`operator`/`viewer`、`site_scope_mode: all|restricted`、末位管理员防删防降级护栏、135 路由 `AccessPolicy` 强制执行）；活跃会话查看与即时吊销（`revoke-others`、跨进程 `sessions.lock`）；原生边缘鉴权（`EdgeApiKey`/`EdgeApiKeyHeader`/`EdgeJwtVerify`、Ed25519 与 webroot 外 HS256 JWT、LSCache 隔离、SHM v4 `LHTak4` 按 Key 滑动窗口限流、Metrics SHM `CL10`、`# BEGIN LITEHTTPD-EDGE-AUTH` 托管同步及脱敏配置包往返）；`BotChallengePreset wp-dynamic`（保护动态 WP/WooCommerce 端点，豁免 webhook，拒绝可伪造 Cookie 绕过）；`litehttpd-audit --ols-config` 规则 **`LHT-OLS-006`**（Gzip/Brotli/Zstd 压缩分级审计）；`litehttpd-explain` 行内 Apache 2.4 有意差异注释与离线边缘鉴权模拟；新增 **Hetzner Cloud DNS**、**Porkbun v3**、**DigitalOcean v2** 三种 DNS-01 驱动（合计 **8 种**），并修复 OLS 1.9.6 `StaticUrlFileCache` 暖缓存命中时 `Options -Indexes` 误报 `403`。
- **`v3.3.0` Proxy Gateway Pro、可观测性、告警中心、DNSPod/Route53、OCSP 与动态白名单（`litehttpd-admin` + `litehttpd-firewalld`）** — C11 热路径与 OLS 补丁零改动。新增多后端加权负载均衡（GCD 归一化 `<= 32` 槽位）与响应头预设（`strict_security`/`cors_api`/`hide_server`）；OLS 原生 Edge Access Lists（`lht_access.htpasswd` 位于 docroot 外 `0:workerGID 0640`，纯标准库 `$6$`/`$apr1$` 与哈希 `lhtk_<8hex>` API Key）；主动上游健康监控（405/501 时 `HEAD -> GET` 回退、真实 24 小时 `288 x 5m` 时间桶、默认只读及按站可选 `auto_eject`、最后存活后端护栏与启动对账）；零补丁 `.rtreport` 实时遥测 + 三层环形时序（`1h/24h/7d`）+ Prometheus `/api/v1/metrics/prometheus`；Access Log 实时流 SSE（截断前脱敏、查询串剥离、logrotate FD 排空）；多通道告警中心（独立 `alerts.key` 金库，支持 Webhook HMAC、Telegram、Slack、Discord、强制 TLS/STARTTLS SMTP，内置 5 条规则）；多文件快照统一 Myers Diff + 崩溃安全 `olsconf_tx_journal.json`；零密钥脱敏 `config export/import`（服务端 HMAC `PreviewToken`、fail-closed `keep_existing`）；多版本 LSPHP 探测与定向切换；**腾讯云 DNSPod（`TC3-HMAC-SHA256`）**与 **AWS Route53（`SigV4`）** DNS-01 及纯标准库 **RFC 6960 OCSP** 装订与在线校验；`litehttpd-firewalld` 持久化动态白名单（`whitelist.db` `0600`、`allow`/`unallow`/`whitelist`、`parent_ban_conflict` 与 `--force`）；119 路由 OpenAPI（`v3.4.0` 已扩展至 **135 路由**）与 **19 工具 MCP 服务器**（默认 16 只读 + 3 可选写入）
- **`v3.2.0` ACME DNS-01 通配符证书、三路 PQC 审计、容器发现与 AI Agent 生态（`litehttpd-admin`）** — 新增纯标准库 ACME DNS-01 通配符与多 SAN 证书（Cloudflare、阿里云 `ACS3-HMAC-SHA256`、Generic Signed Webhook）及 AES-256-GCM 凭据金库（`secrets.key` `0600` + 崩溃安全密钥轮换）、可恢复版本化证书事务与持久化 DNS 清理日志；三路 TLS/PQC 一致性审计（磁盘 PEM vs 本机 OLS vs 公网 DNS，探测 `X25519MLKEM768`、`SecP256r1MLKEM768`、`SecP384r1MLKEM1024`、`MLKEM1024`）及 `EnsureListenerDefaultSSL` 回退证书自动填充；常驻零 exec `/proc/<pid>/cgroup` Systemd 单元关联（`CAP_SYS_PTRACE`）+ 默认关闭的可选 Docker/Podman UDS 容器发现（`SO_PEERCRED`）；6 作用域最小权限 Bearer API 令牌（`read`、`diag:read`、`proxy:write`、`cert:write`、`defense:write`、`admin`，改密与登出仅限会话）、OpenAPI 3.1.0 规范（`GET /api/v1/openapi.json` & `litehttpd-admin openapi`）、纯标准库 MCP JSON-RPC 2.0 stdio 服务器（`litehttpd-admin mcp`，默认 `--read-only`）、官方 Agent Skill（`skills/litehttpd-admin/SKILL.md`）、`HEAD 501 -> GET` 探测回退及三策略 `netguard` SSRF/云元数据防护
- **`v3.1.0` 原生 `lsi_confparser_t` 全局模块配置与 `RateLimit` 时间单位（C11）** — `litehttpd_htaccess.so` 接入 OLS `1.9.6` 原生 `lsi_confparser_t`（`LSI_CFG_SERVER`、25 个按长度升序排列的前缀安全 `config_keys`、`pthread_rwlock_t` 原子快照切换、单调 `mod_cfg_gen` 缓存失效与 fail-closed 保留上一份有效配置）。`module litehttpd_htaccess { param ... }` 中的全局默认值（`HTAccessStatCacheTTL`、`PolicySignMode`、`BotChallenge*`、`ALTCHA*`、`RateLimit`、`BruteForce*`、`AIPolicy*`、`VerifiedBot*`）可直接作用于 OLS Worker——即使虚拟主机没有 `.htaccess` 或设置了 `AllowOverride None`；`RateLimit` 在 C11 与 Go 端统一支持 `s`/`m`/`h` 窗口单位
- **`v3.0.0` 零拷贝 `dir_plan_t` 热路径引擎（无 `.htaccess` `+89.0%`，200 行 WP `+92.0%`）** — 不可变引用计数 `dir_plan_t` 快照、64 位递归 `feature_mask`、预编译 `htre` 正则边表、`on_uri_map_early` → `on_uri_map` 交接、有界短 TTL Stat/负缓存（`HTACCESS_STAT_CACHE_TTL_MS`，默认 `1000 ms`，范围 `0..5000`）、`openat(O_PATH|O_NOFOLLOW|O_DIRECTORY)` 符号链接隔离与 SHM Cacheline 9 跨进程原子 `policy_epoch` 即时失效。Rocky Linux 9 绑核实测较 `v2.14.2`：无 `.htaccess` `35,594 → 67,287 RPS`（**`+89.0%`**，达到原版 OLS 的 `76.9%`；`TTL=0` 时 **`+65.0%`**），50 行 3 级 `.htaccess` **`+52.2%`**，200 行 WordPress `.htaccess` `6,061 → 11,636 RPS`（**`+92.0%`**，P50 **`-69.2%`**：`11.77 → 3.63 ms`）
- **可选独立零 PHP 控制面板（`litehttpd-admin` v3.4.3 — Paper Grid 工作台）** — 纯标准库 Go `1.27.5`（`CGO_ENABLED=0`）+ Svelte `5` / Vite `8` Paper Grid UI（默认跟随系统 `System | Light | Dark` 零闪烁主题、严格 CSP `script-src 'self'`、无边框 3 组 8 视图导航、中英双语 `FieldHint` 字段解释），独立 RPM/DEB 包（`x86_64` & `aarch64`）：TOTP 2FA（SVG QR + 恢复码）、Schema v2 多管理员 RBAC 与活跃会话管理、完整 OLS `1.9.6` WebAdmin 对等能力（8 标签页虚拟主机详情、监听器与外部处理器 CRUD 含 TLS 1.3 PQC / HTTP/3 QUIC、压缩与 MIME 含 Zstd `1.6.0` `.lzs`、调优与安全、多文件原子 `ApplyMulti` 回滚 + Myers Diff + `olsconf_tx_journal.json`）、Proxy Gateway Pro（11 种应用画像、加权负载均衡、响应头预设、OLS 原生与原生边缘鉴权 Access Lists、主动健康监控、实时 SSE/WS/三路 TLS 与 OCSP 诊断）、8 种 DNS-01 驱动、可观测性与告警中心（`.rtreport`、三层环形时序、Prometheus 导出器、Access Log SSE、5 条内置规则）、多版本 LSPHP 切换、双层 5D 防御（`module litehttpd_htaccess` 全局默认 + 站点托管 `.htaccess` + `firewalld` 动态白名单）以及 AI Agent 生态（JSON CLI、6 作用域 Bearer 令牌、135 路由 OpenAPI 3.1.0、19 工具 `litehttpd-admin mcp`、`skills/litehttpd-admin/SKILL.md`）
- **137 种 .htaccess 指令类型（76/76 套件全通过：70 项双引擎差分 + 6 项原生扩展）** — Header（`set`/`always`/`append`/`merge`/`add`/`unset`/`edit`/`edit*`，`onsuccess` 严格限定于 `2xx`/`304`）、Redirect（`Redirect`/`RedirectPermanent`/`RedirectTemp`/`RedirectMatch`，按 RFC 3986 保留查询串与 `#fragment` 且命中 PCRE2 资源上限 fail-closed）、RewriteRule/RewriteCond（含 `[QSD]`、`[QSA]`、`[E=verifycaptcha]`）、SetEnv、Expires、`AddDefaultCharset`（MIME 作用域与跨 `<Files>`/`<FilesMatch>`/`<If>`/子目录 `Off` 统一覆写）、php_value/php_flag、Options（含 `-Indexes` / `-FollowSymLinks`）、`<If>` 嵌套容器（`<FilesMatch>`/`<Limit>`/`<If>`）、`Require expr`/`not expr`、`<RequireNone>`/`<RequireAll>`/`<RequireAny>`、`AuthGroupFile` + `Require group`、加固版 AuthType Basic（bcrypt cost 上限 + 正向 HMAC 缓存 + `HTACCESS_VHROOT`/`LITEHTTPD_AUTH_ALLOWED_DIRS` 路径边界）、DirectoryIndex、FilesMatch（64 槽 PCRE2 JIT 缓存）、ESI、原生边缘鉴权（`EdgeApiKey`/`EdgeApiKeyHeader`/`EdgeJwtVerify`）、5 维 BotChallenge（`BotChallengePreset wp-login|ai-bots|wp-dynamic`）+ ALTCHA v1、RateLimit（`action=challenge|ban`）、RFC 9421 `VerifiedBot` + `BOT_SCORE`、目录级 `AIPolicy` + `AIPolicyVerify`（`Content-Signal` + RSL `Link` + `402`/`403`/PoW）、LSCache、ModSecurity 桥接等；完整 76 项实测见 [COMPATIBILITY_SCOREBOARD.md](COMPATIBILITY_SCOREBOARD.md)
- **默认抗量子 TLS 1.3 & HTTP/3（`X25519MLKEM768`）** — LiteHTTPD-Full 静态集成 `BoringSSL 0.20260713.0` + `lsquic 4.12.1`，默认启用混合抗量子密钥交换 `X25519MLKEM768`（NIST FIPS 203 ML-KEM-768 + X25519）并支持旧客户端平滑回退经典 `X25519`，具备全链路构建态符号门禁与 OpenSSL 3.5 双 `SslContext`（`:7080` + `:8443`）实测握手验证（纯新建握手 P50 增量仅 `+0.225 ms`）
- **RFC 9421 Web Bot Auth、官方爬虫 CIDR 与可编程 `BOT_SCORE`** — 纯 `std` Rust RFC 8941/9421 Ed25519 验签（强制 `Signature-Agent` 绑定、`strict`/`compat` 双模式、可选 `LHTvb4` 共享内存防重放）+ 每爬虫独立合并 IPv4/IPv6 CIDR 信任包（`/etc/litehttpd/verified-bots.conf`，配 `litehttpd-update-verified-bots` 零重定向供应链同步）、右向左多跳 `LITEHTTPD_TRUSTED_PROXIES` 剥离、7 个防篡改 `VERIFIED_BOT*`/`BOT_SCORE*` 环境变量及 `AIPolicyVerify` 防伪造联动（详见 [docs/verified-bot-auth.md](docs/verified-bot-auth.md)）
- **Ed25519 策略签名完整性与 LKG 原子热更新（`litehttpd-policy`）** — 纯 `std` Rust RFC 8032 PureEd25519 签名验证（`LHTSIG-V1` 强绑定 `domain` + `scope` + 单调 `version` + `expires` + `sha256`，零 OpenSSL/BoringSSL 依赖）、可选只读 Manifest 防双删与防回滚，以及 `LITEHTTPD_ON_POLICY_ERROR=last-known-good` 在被篡改或语法错误时无缝回退保留上一份已验证策略（详见 [docs/policy-integrity.md](docs/policy-integrity.md)）
- **目录级 `AIPolicy`（声明 + 运行时执行一体化）** — 按目录配置 `AIPolicy search=allow ai-train=payment ai-input=challenge`、`AIPolicySignal On`、`AIPolicyLicense /licenses/rsl.xml`、`AIPolicyExempt` 与 `AIPolicyBot`：早阶段向 `<If>`/`Require expr` 导出 `AI_BOT_CATEGORY`/`AI_BOT_NAME`/`AI_POLICY_ACTION`，自动发送三态 `Content-Signal` + 无损去重 RSL `Link` + `Vary: User-Agent`，并强制执行 `402 Payment Required`、`403` 或隔离三态 `BotChallenge` PoW（详见 [docs/ai-policy.md](docs/ai-policy.md)）
- **离线策略模拟器与 CI 断言门禁（`litehttpd-explain`）** — 与 `litehttpd_htaccess.so` 共享同一 `litehttpd_core_objs` 对象库（零 OLS 进程、零 SHM/网络），输出 10 阶段逐条执行追踪（`--format text|json`，含 `--ua`、`AIPolicy` 与 `--policy-signing` 签名诊断），支持 `AllowOverride`/`AllowOverrideList` 模拟、`--auth-env`/`--auth-file` 凭据脱敏、默认拒绝 root 运行、`--expect-status`/`--expect-header`/`--expect-location`/`--expect-uri` CI 断言与 `litehttpd-audit explain` 透传
- **纯 `std` Rust 安全核心（`litehttpd-core` ABI v7）** — 零外部 crate、静态链接进 `litehttpd_htaccess.so`（`catch_unwind` FFI 隔离），驱动原生边缘鉴权（RFC 8032 Ed25519 / webroot 外 HS256 JWT + 恒定时间 SHA-256 API Key）、RFC 9421 Web Bot Auth + CIDR 匹配、SHA-512 + PureEd25519 验签、`AIPolicy` 确定性 O(N) 分类与安全格式化、统一密码学与 Basic Auth/`$apr1$`/`{SHA}`、BotChallenge 解析与安全渲染、ALTCHA v1、引号感知 ESI 流式状态机、动态 ESI 有界增量 HTTP/1.1 + RFC 9112 Chunked 解析器与单趟 `ap_expr` 词法/AST 解析器
- **零侵入安全可观测性** — Master-`mmap` `0640` 无锁原子 SHM 指标页（`/run/litehttpd/metrics.shm`，`fork()` 前立即 `close(fd)`，支持 `feature_flags` 滚动升级与 Cacheline 6/7 扩展）、`litehttpd-firewalld metrics [--prometheus|--json]` CLI 与默认关闭的纯数字回环 HTTP `/metrics` Exporter（绝不暴露 IP 列表）
- **原生 5 维人机防御与纯 `std` Rust ALTCHA v1** — `BotChallengeMode on-demand`、`RateLimit action=challenge|ban`、可选 `BotChallengeFailLimit`、`BotChallengeConnLimit`、`BruteForceAction challenge|challenge-drop`、`BotChallengePreset`、`BotChallengeEscalate firewall`、`BotChallengeDebugHeader`，以及零 CDN 的 SHA-256 `BotChallengeProvider altcha`
- **Rust 签名、运维与迁移工具链** — `litehttpd-policy`（Ed25519 `keygen`/`sign`/`verify`/`manifest-gen`/`inspect` + RFC 9421 `bot-*` + `vault-touch-stamp`）、`litehttpd-firewalld`（管理员分级 IPv4/IPv6 CIDR 与单 IP `ban`/`unban`/`flush`、防重叠与保护网段护栏、`status [--source <src>] [--json]`、`metrics [--prometheus|--json]`）与 `litehttpd-audit [--format text|json|sarif] [--strict]`（只读 137 指令 `.htaccess` 容器结构栈、真实 `ap_expr`、`LHT-AI-001`、配置边界、安全提示审计、**`--ols-config`** 静态 OLS/WordPress 配置审计 `LHT-OLS-001..006` / `LHT-WP-001..002` 及 `explain` 子命令）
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
| **指令数** | 137 个指令类型（含原生边缘鉴权、OLS 原生 RewriteEngine、逐请求 `php_value`、`readApacheConf`、`workerUser lswrkr` 与可选 `workerVault`） | 137 个指令类型（内置 PCRE2 引擎执行 `RewriteRule`，模块直接执行 `EdgeApiKey`/`EdgeJwtVerify`、`Options -Indexes`、`VerifiedBot`、`AIPolicy` 与 Ed25519 策略签名；`php_value` 降级） |
| **适用场景** | 生产环境、完整 Apache 迁移 | 快速评估、Docker |

## 性能

### `v3.0.0` 零拷贝 `dir_plan_t` 提速对照（Rocky Linux 9 绑核：2 OLS 物理核 vs 4 `wrk` 核，`wrk -t4 -c64 -d10s`，3 轮中位数，0 错误）

| 场景 | `v2.14.2` | `v3.0.0`（`TTL=0`） | **`v3.0.0`（`TTL=1000` 默认）** | 参考原版 OLS `1.9.6` |
| :--- | :--- | :--- | :--- | :--- |
| 无 `.htaccess` | 35,594.3 RPS（P50 `1.040 ms`） | 58,741.4 RPS（`+65.0%`） | **67,287.2 RPS（`+89.0%`，P50 `0.557 ms`）** | 87,482.9 RPS（P50 `0.440 ms`） |
| 50 行 3 级 `.htaccess` | 16,144.7 RPS（P50 `2.470 ms`） | 23,399.4 RPS（`+44.9%`） | **24,569.2 RPS（`+52.2%`，P50 `1.640 ms`）** | *N/A* |
| **200 行 WP 3 级 `.htaccess`** | 6,060.7 RPS（P50 `11.770 ms`，P99 `48.71 ms`） | 11,356.2 RPS（`+87.4%`） | **11,636.0 RPS（`+92.0%`，P50 `3.630 ms` `-69.2%`，P99 `30.48 ms` `-37.4%`）** | *N/A* |

### 历史核隔离基准实测（`v2.14.0` / OLS `1.9.6`，8 vCPU KVM 4C 服务端 / 4C `wrk`，AlmaLinux 9，5 × 20s 中位数，0 错误）

| 场景 | Apache 2.4 (`mpm_event`) | **LiteHTTPD-Full `v2.14.0`** | 原版 OLS `1.9.6` |
| :--- | :--- | :--- | :--- |
| 静态 4 KB（无 `.htaccess`） | 72,276 RPS（`67.1 MB` RSS） | **61,353 RPS**（**`49.3 MB` RSS**，`-26.5%`） | 197,521 RPS（`46.1 MB`） |
| 静态 4 KB（4 行 `.htaccess`） | 62,754 RPS（P99 `1.38 ms`） | **57,036 RPS**（P99 **`1.33 ms`**，`50.4 MB`） | *N/A（忽略 ACL/Header）* |
| **静态 4 KB（200 行 WP `.htaccess`）** | 20,509 RPS（P99 `133.24 ms`，`87.1 MB`） | **17,313 RPS**（**P99 `4.43 ms`**，**`55.5 MB`**） | *N/A（忽略 ACL/Header）* |
| `Require all denied`（`403`） | 69,531 RPS（P99 `2.36 ms`） | **63,419 RPS**（**P99 `1.23 ms`**） | *N/A（**返回 200 绕过**）* |
| `RewriteRule [R=301]` | 67,097 RPS（P99 `0.95 ms`） | **87,579 RPS**（**较 Apache +30.5%**） | 396,150 RPS（P99 `0.26 ms`） |
| 静态 Zstd `1.6.0`（`.lzs`，64 KB JS） | — | **60,378 RPS**（`P50 0.740 ms`，带宽 `-83.8%`） | — |
| 原生 5D 防御（`RateLimit` 429 / `BotChallenge`） | — | **52,748 / 50,307 RPS**（`P99 < 1.6 ms`） | — |
| TLS 1.3 PQC（`X25519MLKEM768` 纯新建握手） | — | **P50 `0.816 ms`（`+0.225 ms`）**，`4,206 次/秒` | — |

历史 WordPress PHP 整栈对照（v2.0.3，Linode 4C/8G，PHP 8.3）：未缓存 PHP `292 RPS`（Apache `274` / 原版 OLS `258`），WordPress 插件兼容性 **9/9 与 Apache 一致**。完整测试报告见 [benchmark.md](docs/src/content/docs/zh/performance/benchmark.md)。

## 与 CyberPanel .htaccess 模块对比

LiteHTTPD 支持 **137 种指令类型**，CyberPanel 约 29 种。CyberPanel 的所有功能均已覆盖，并提供更多能力，包括 RewriteRule 执行、If/ElseIf/Else 条件块、ap_expr 引擎、Require expr / `<RequireNone>` / `AuthGroupFile` / `AllowOverrideList`、原生边缘鉴权（`EdgeApiKey`/`EdgeApiKeyHeader`/`EdgeJwtVerify`）、RFC 9421 `VerifiedBot` + `BOT_SCORE`、目录级 `AIPolicy` + `AIPolicyVerify`、Ed25519 `.htaccess` 签名完整性与 LKG 热更新、AuthType Basic、Options、ESI、BotChallenge、RateLimit、ModSecurity 桥接、`readApacheConf` 与离线模拟器 `litehttpd-explain`。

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

包含 1,390+ C/C++ 测试（CTest Debug + ASan/LSan/UBSan）、137 个纯 `std` Rust 单元/变异模糊/UDS 集成测试（含真实 `rustc 1.75.0` MSRV 门禁）、`.so` 动态导出基线（399 符号 0 漂移）、9 路跨语言 Clang libFuzzer 套件（`-DBUILD_FUZZING=ON`）以及真实 Apache 2.4 vs OLS 差分一致性套件（`tests/e2e/compare/conformance.py`，76 用例全通过：70 项双引擎对照 + 6 项原生扩展，详见 [COMPATIBILITY_SCOREBOARD.md](COMPATIBILITY_SCOREBOARD.md)）：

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
