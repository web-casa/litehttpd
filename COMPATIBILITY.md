# LiteHTTPD (OLS .htaccess 模块) 兼容性报告

> 基于 LiteHTTPD **v2.14.0**（OpenLiteSpeed 1.9.6 补丁版 + 原版 OLS Thin 模式）与真实 Apache 2.4 差分一致性套件的实测结果。
> 完整实时记分板见 [**COMPATIBILITY_SCOREBOARD.md**](COMPATIBILITY_SCOREBOARD.md)（每次 CI 自动对真实 Apache 2.4 与 OLS 跑 76 项差分验证并阻断回归）。
> 更新日期：2026-12-19

---

## 测试概览

| 项目 | 结果 |
|------|------|
| 真 Apache 2.4 差分一致性记分板 | **9/9 指令家族全部通过**（`shared`: **67/70** 完全一致 + **3** 项已建档有意差异，**0** 失败；`litehttpd_only`: **6/6** 通过，总计 **76/76**，详见 [COMPATIBILITY_SCOREBOARD.md](COMPATIBILITY_SCOREBOARD.md)） |
| C/C++ 单元 / 属性 / 兼容 / Confconv / Explain 测试 | 1,390/1,390 通过（Debug + ASan/LSan/UBSan），`.so` 导出基线 399 符号 0 漂移 |
| Pure-`std` Rust 单元 / 变异模糊 / UDS 集成测试 | 137/137 通过（`litehttpd-core` 65 + `litehttpd-audit` 16 + `litehttpd-policy` 4 + `litehttpd-firewalld` 52，同步在真实 `ubuntu:22.04` `rustc 1.75.0` MSRV 验证）+ 1,000 组 OpenSSL 3.5.5 Ed25519 互操作差分测试 |
| 跨语言 Clang libFuzzer 套件 | 9 目标全通过（`fuzz_parser`, `fuzz_cidr`, `fuzz_redirect`, `fuzz_rewrite_native`, `fuzz_header`, `fuzz_rust_ffi`, `fuzz_policysig`, `fuzz_aipolicy`, `fuzz_webbotauth`），CI `fuzz-smoke` 阻断门禁 |
| 真实 OLS 容器 E2E 套件 | `E2E-1` – `E2E-15`（含 v2.12.0 RFC 9421 Web Bot Auth + `LHTvb4` 防重放 + `BOT_SCORE` + `AIPolicyVerify` + CL8 指标、v2.11.0 目录级 `AIPolicy` + Ed25519 `litehttpd-policy` 签名、v2.10.0 `Require expr`/`<RequireNone>`/`AuthGroupFile`/`RedirectPermanent`/`Header edit`/`litehttpd-explain`、真实 `nftables` CIDR、5D BotChallenge/HTTPS ALTCHA v1、动态 Chunked ESI、SHM Metrics、`[QSD]`、`litehttpd-audit`） |
| WordPress 生态插件验证 | LiteSpeed Cache 7.7、WP-Optimize 4.5.0、W3 Total Cache 2.9.1、All In One WP Security 5.4.6、Sucuri Security、Wordfence、Yoast SEO、Rank Math SEO、Redirection、Safe Redirect Manager、ShortPixel、EWWW |
| 测试覆盖的应用 | WordPress 6.9.1、Nextcloud 27、Drupal 10.x、Laravel 10.x |

---

## 一、模块支持的 .htaccess 指令（共 135 种 `DIR_*` 指令类型）

### 响应头控制
| 指令 | 兼容状态 | 说明 |
|------|---------|------|
| `Header set/append/merge/add/unset/edit/edit*` | ✅ 完全兼容 | 通过 LSIAPI 设置或正则替换响应头（支持 `env=` 条件；v2.10.0 修复 OLS 自定义响应头覆盖前先移除，确保 `Header set`/`edit`/`edit*` 不重复发射头行） |
| `Header always set/append/merge/add/unset/edit/edit*` | ✅ 完全兼容 | 包括错误响应也生效；v2.10.0 补齐子目录 `Header always` 覆盖父目录同名指令的遮蔽语义 |
| `RequestHeader set/unset` | ✅ / ⚠️ 有意差异 | `RequestHeader set` 完全兼容；原版 OLS 无 `remove_req_header` LSIAPI，`RequestHeader unset` 将 `HTTP_*` 清空为 `""` 防止泄露原值（见 `HDR-05`） |

### URL 重写与重定向
| 指令 | 兼容状态 | 说明 |
|------|---------|------|
| `RewriteEngine On/Off`、`RewriteBase`、`RewriteOptions` | ✅ 完全兼容 | Full 模式优先走 OLS 原生重写 fast-path，Thin 模式由模块内置 PCRE2 引擎直接执行 |
| `RewriteCond`、`RewriteRule` | ✅ 完全兼容 | 支持 `$0`-`$9`、`%0`-`%9`、`%{VAR}`、`-f`/`-d`/`-s`、链式原子 `path`/`query` 同步、`[L]`/`[END]`/`[R]`/`[NC]`/`[QSA]`/`[QSD]`/`[F]`/`[G]`/`[E=NAME:VAL]`（含 `[E=verifycaptcha]`） |
| `Redirect` / `RedirectMatch` / `RedirectPermanent` / `RedirectTemp` | ✅ 完全兼容 | 301/302/303/307/308/410，支持 `$1`~`$9` 反向引用、路径后缀拼接与入站查询串保留（与 Apache `mod_alias` 一致） |
| `FallbackResource` | ✅ 完全兼容 | 前端控制器回退路由（无匹配文件时内部重写至目标路径） |
| `RewriteMap` | ⚠️ 仅解析识别 | 出于 `.htaccess` 安全边界设计，模块不执行每目录 `RewriteMap`；请配置在 OLS 原生 vhost 配置中 |

### 条件块与文件匹配容器
| 指令 | 兼容状态 | 说明 |
|------|---------|------|
| `<If>` / `<ElseIf>` / `<Else>` | ✅ 完全兼容 | 由静态链接的纯 `std` Rust `litehttpd-core` 单趟 `ap_expr` 词法/AST 解析器驱动（支持 `&&`/`||`/`!`/`==`/`!=`/`=~`/`!~`/`-f`/`-d`/`-s`/`-l`/`-e`/`-ipmatch`/`-R`/`tolower`/`toupper` 等） |
| `<Files>` / `<FilesMatch>` | ✅ 完全兼容 | 精确文件名与 PCRE2 正则匹配，通过 `URI_MAP` 钩子对静态文件与 PHP 同样生效 |
| `<IfModule>` | ✅ 完全兼容 | 条件模块检测，支持 `!` 前缀否定，最多 16 层嵌套 |
| `<RequireAll>` / `<RequireAny>` / `<RequireNone>` / `<Limit>` / `<LimitExcept>` | ✅ 完全兼容 | 完整支持 Apache 2.4 三态授权容器（`<RequireNone>` 自动折叠匿名 `DENIED_NO_USER` → `NEUTRAL`，避免误触 401）与 HTTP 方法限制 |

### 访问控制、认证与服务器治理
| 指令 | 兼容状态 | 说明 |
|------|---------|------|
| `Order` / `Allow from` / `Deny from` / `Satisfy` | ✅ 完全兼容 | Apache 2.2 风格 ACL，支持 IPv4/IPv6 CIDR 与 `::ffff:` 解包 |
| `Require all granted/denied`、`Require ip` / `Require not ip`、`Require env`、`Require [not] expr` | ✅ 完全兼容 | Apache 2.4 风格 ACL 与完整 `ap_expr` 授权（独立否定 `Require not` 按安全 fail-closed 返回 403，见 `AUTH-13`） |
| `AuthType Basic` / `AuthName` / `AuthUserFile` / `AuthGroupFile` / `Require valid-user` / `Require user` / `Require group` | ✅ 完全兼容 | Rust `litehttpd-core` 解析 Basic Auth / `$apr1$` / `{SHA}` + C `crypt_r` + bcrypt cost 上限 + 256 槽 HMAC 正向缓存 + 32 槽 `AuthGroupFile` 缓存（支持 `\` 续行）；`AuthUserFile` 与 `AuthGroupFile` 统一受 `doc_root` / `HTACCESS_VHROOT` / `LITEHTTPD_AUTH_ALLOWED_DIRS` 与逐层 `openat(O_NOFOLLOW)` 保护；已认证非组成员返回 403（见 `AUTH-08`） |
| `AllowOverride` ∪ `AllowOverrideList` | ✅ 完全兼容 | 支持最多 64 项精确指令白名单与分类权限取并集、格式错误 fail-closed，以及容器剥离防 fail-open 保护（`litehttpd-confconv` 与 `litehttpd-explain` 全链路打通） |

### 缓存、过期与 ESI
| 指令 | 兼容状态 | 说明 |
|------|---------|------|
| `ExpiresActive` / `ExpiresByType` / `ExpiresDefault` | ✅ 完全兼容 | 按 MIME 类型设置过期时间并生成 `Cache-Control: max-age`（注意 OLS 全局 `expiresByType` 优先级） |
| `CacheEnable` / `CacheDisable` / `CacheMaxExpire` / `CacheDefaultExpire` | ✅ 完全兼容 | LiteHTTPD / LSCache 缓存控制桥接 |
| `EsiEnable On/Off` | ✅ 完全兼容 | 纯 `std` Rust `litehttpd-core` 引号感知 ESI 流式引擎，支持静态与动态（含 RFC 9112 `Transfer-Encoding: chunked`，64 KiB 有界增量解析与双 Worker `SO_REUSEPORT` 错峰对冲）`<esi:include>` |

### 5 维人机防御、速率限制、暴力破解与 WAF 桥接
| 指令 | 兼容状态 | 说明 |
|------|---------|------|
| `BotChallenge*`（17 条指令）+ `Altcha*`（4 条指令） | ✅ 完全兼容 | 原生 5 维触发（`RateLimit`、`BruteForce`、`ConnLimit`、可选 `FailLimit`、`Preset` 含 `wp-login`/`ai-bots`/`wp-dynamic`、`[E=verifycaptcha]`、`BotChallengeIf`/`AltchaIf`），支持内置 JS PoW 与零 CDN 纯 `std` Rust ALTCHA v1（SHA-256 + 4-way 防重放表），可升级至 `litehttpd-firewalld` |
| `RateLimit` | ✅ 完全兼容 | 基于 docroot/声明文件 64 位作用域 SHM 计数，支持 `action=deny|throttle|log|challenge|ban` 与 `burst=` |
| `BruteForce*`（9 条指令） | ✅ 完全兼容 | 暴力破解防护（`block`/`throttle`/`challenge`/`challenge-drop`），支持受信任代理 `X-Forwarded-For`、白名单、路径保护与 `litehttpd-firewalld` 内核封禁升级 |
| `SecRuleEngine On/Off/DetectionOnly` | ⚠️ 桥接支持 | 桥接 OLS `modsecurity-ls`（注意 OLS 1.9.5+ `modsecurity always` 下不允许 `.htaccess` 关闭；`DetectionOnly` 桥接为 `On`） |

### 目录级 AI 授权声明、爬虫密码学核验与可编程 `BOT_SCORE`（v2.11.0 / v2.12.0 新增）
| 指令 | 兼容状态 | 说明 |
|------|---------|------|
| `VerifiedBot On/Off`、`VerifiedBotNonceReplay On/Off`、`VerifiedBotMaxWindow`、`VerifiedBotSigPolicy strict\|compat` | ✅ 原生支持 | 纯 `std` Rust RFC 9421 Ed25519 Web Bot Auth + 每爬虫合并 CIDR 核验（`/etc/litehttpd/verified-bots.conf`）、右向左 `LITEHTTPD_TRUSTED_PROXIES` 剥离、`LHTvb4` 防重放表，以及 7 个防篡改 `VERIFIED_BOT*` / `BOT_SCORE*` 环境变量导出 |
| `AIPolicyVerify Off\|spoof-deny\|spoof-challenge\|require-verified` | ✅ 原生支持 | 将 `VerifiedBot` 接入 `AIPolicy`（伪造爬虫免疫 `AIPolicyExempt`；缺失或空信任包 fail-closed `500`；自动注入 `X-LiteSpeed-Cache-Control: no-cache` + `Vary: User-Agent, Signature, Signature-Input` 防缓存投毒） |
| `AIPolicy`（`Off` 或 `<search\|ai-train\|ai-input>=<allow\|deny\|payment\|challenge>`） | ✅ 原生支持 | 目录顶层细粒度继承；早阶段导出 `AI_BOT_CATEGORY`/`AI_BOT_NAME`/`AI_POLICY_ACTION` 供 `<If>`/`Require expr` 消费，执行阶段返回 `200`/`403`/`402 Payment Required` 或交由三态隔离 `BotChallenge` PoW（免疫 `ErrorDocument 402/403` 覆盖） |
| `AIPolicySignal On/Off` | ✅ 原生支持 | 自动发射三态 `Content-Signal` 响应头（仅输出显式声明类别，绝不捏造未声明类别的 `yes`）与防缓存污染 `Vary: User-Agent` |
| `AIPolicyLicense <url>\|Off\|None` | ✅ 原生支持 | 校验安全 URL 并无损追加去重 RFC 8288 + RSL `<url>; rel="license"; type="application/rsl+xml"`（保留已有 `rel="preload"`），同时写入 402/403 JSON 响应 |
| `AIPolicyExempt <regex>`、`AIPolicyBot <none\|search\|ai-train\|ai-input> <ua-token>` | ✅ 原生支持 | 目录级 PCRE2 正则豁免与自定义爬虫分类覆写（子目录/后声明优先） |

### 原生边缘认证（v3.4.0 新增）
| 指令 | 兼容状态 | 说明 |
|------|---------|------|
| `EdgeApiKey`、`EdgeApiKeyHeader` | ✅ 原生支持 | 纯 `std` Rust SHA-256 全量常量时间比对（严禁明文 Key，仅支持 `Off` 或 `sha256:<64hex> [label=<id>] [rate=<N>/<W>s]`），`EdgeApiKeyHeader <Header-Name|default>` 自定义请求头；命中 `rate=` 由 SHM `SHM_TBL_AK` 跨 Worker 限流（不可用 fail-closed `503`），响应强制 `Cache-Control: private, no-store` 与 `Vary` 隔离共享缓存 |
| `EdgeJwtVerify` | ✅ 原生支持 | 纯 `std` Rust 严格 RFC 7519 JWT 验签（严禁 `.htaccess` 内联对称密钥，仅支持 `Off`、`eddsa:pub:<43-b64url>` Ed25519 公钥或 `hs256:file:<abs-path>` 受限外部密钥文件），支持 `iss=`/`aud=`/`leeway=<0..300>`/`header=<HeaderName>`，防算法混淆与重复关键声明 |

### PHP 配置、Handler、类型与环境变量
| 指令 | 兼容状态 | 说明 |
|------|---------|------|
| `php_value` / `php_flag` / `php_admin_value` / `php_admin_flag` | ✅ 完全兼容 | Full 模式经 `0001` 补丁逐请求直传 LSPHP，内置 `PHP_INI_SYSTEM` 黑名单保护；Thin 模式安全降级 |
| `AddHandler` / `SetHandler` / `RemoveHandler` / `Action` | ✅ 完全兼容 | 处理器映射与清理 |
| `AddType` / `RemoveType` / `ForceType` / `DefaultType` / `AddEncoding` / `AddCharset` / `AddDefaultCharset` / `DirectoryIndex` | ✅ 完全兼容 | MIME、编码、字符集与目录索引控制 |
| `SetEnv` / `SetEnvIf` / `SetEnvIfNoCase` / `BrowserMatch` | ✅ 完全兼容 | 环境变量与大小写不敏感正则匹配 |
| `Options`、`ErrorDocument` | ✅ 完全兼容 | `Options -Indexes` / `-FollowSymLinks` 由模块直接强制返回 403；`ErrorDocument` 支持外部 URL、引号文本与本地路径 |

### 配套签名、离线模拟、审计与运维工具
| 工具 | 说明 |
|------|------|
| `litehttpd-policy` | 纯 `std` Rust Ed25519 `.htaccess` 策略签名工具（`keygen` 原子 `0600` 私钥生成、`sign`、`verify`、`manifest-gen`、`inspect`），零外部依赖，配合进程级 `LITEHTTPD_POLICY_SIGNING` 与 `LITEHTTPD_ON_POLICY_ERROR=last-known-good` 实现防篡改、防跨目录复制、防回滚与原子热更新 |
| `litehttpd-explain` | 独立 C11 离线 `.htaccess` 策略模拟器与 CI 断言门禁工具（与 `litehttpd_htaccess.so` 共享 `litehttpd_core_objs` 对象库，零 OLS 进程/SHM/网络），输出 10 阶段追踪（`--format text|json`，含 `--ua`、`AIPolicy`、`EdgeApiKey`/`EdgeJwtVerify`、`--policy-signing` 签名状态、Apache 有意差异内联标注 `stages[].parity` / `parity_divergences[]`）、`AllowOverride`/`AllowOverrideList`、完整凭据脱敏（`Authorization`/`X-API-Key`/自定义 EdgeAuth 头）、`--expect-status`/`--expect-header`/`--expect-location`/`--expect-uri` |
| `litehttpd-firewalld` | 内核级封禁守护进程（`nftables` 独立单 IP + CIDR 三态 interval 集合，老内核 `EOPNOTSUPP` 回退 `iptables`/`ip6tables`），支持 `SO_PEERCRED` 管理员分级 `ban`/`unban`/`flush`（含 IPv4/IPv6 CIDR 规范/非重叠/保护护栏）、`status [--source] [--json]`、`metrics [--prometheus|--json]`（含 Cacheline 6 & 7 指标）与可选回环 HTTP `/metrics` Exporter |
| `litehttpd-audit` | 只读 `.htaccess` 迁移与 CI 审计工具（`--format text|json|sarif`、`--strict`、`explain` 透传子命令），内建 135 指令完整表、真实 `litehttpd-core` `ap_expr` 校验（含 `Require expr`）、`EdgeApiKey`/`EdgeJwtVerify`（`LHT-EDGE-001`/`LHT-EDGE-002`）、OLS 1.9.6 压缩分层体检（`LHT-OLS-006`）、`AIPolicy` 静态规则（`LHT-AI-001`）、C 解析器对齐容器嵌套栈（`LHT-STRUCT-001`）、执行器对齐参数边界（`LHT-CFG-001`）与安全加固提示（`LHT-SEC-001`） |
| `litehttpd-confconv` / `readApacheConf` | Apache `httpd.conf` → OLS 配置转换器（65+ 指令、面板检测、Macro、SSL 扩展、`AllowOverrideList`、`RedirectPermanent`/`RedirectTemp`） |

---

## 二、不支持或需改用 OLS 原生配置的指令

| 指令 | 原因 | 替代方案 |
|------|------|---------|
| `RewriteRule [P]` / `ProxyPass` / `ProxyPassReverse` | 反向代理目标必须在服务器/vhost 层配置 | 在 OLS vhost 配置 External App + Proxy Context |
| `RewriteMap` | 每目录 `.htaccess` 执行外部映射存在安全风险 | 在 OLS vhost 原生 `rewrite` 块配置 |
| `<Directory>` / `<Location>` / `<VirtualHost>` | Apache 规范即禁止在 `.htaccess` 中使用 | 迁移到 OLS vhost 配置，或改用 `<Files>`/`<FilesMatch>`/`<If>` |
| `FileETag None` | OLS 原生管理 ETag 生成 | 由 OLS 服务器层或前端 CDN 控制 |
| `AddOutputFilterByType DEFLATE` / `BrotliCompressionQuality` | OLS 使用原生压缩引擎（含静态 Zstd 1.6.0 / Brotli / Gzip） | 在 `httpd_config.conf` 配置 `enableGzipCompress`、`enableBrCompress`、`enableZstdCompress` |
| `SecRule` / `SecRuleRemoveById` / `SecRuleRemoveByTag` | ModSecurity 规则变更仅允许在服务器/vhost 层执行 | 使用 OLS vhost ModSecurity 规则与 `ctl:ruleRemoveTargetById`（libmodsecurity 3.0.18+） |
| `BotChallengeSensitivity` | 刻意不提供黑盒 0-100 灵敏度旋钮 | 使用 `BotChallengeMode on-demand` 与正交显式阈值（`RateLimit` / `BotChallengeFailLimit` / `BotChallengeConnLimit` / `[E=verifycaptcha]`） |

> 使用 `litehttpd-audit --format text /path/to/site` 可在迁移前自动扫描整个站点目录并输出逐行修复建议。

---

## 三、WordPress 缓存插件兼容性详情

### LiteSpeed Cache 7.7

| 测试项 | 结果 | 详情 |
|--------|------|------|
| 插件安装与激活 | ✅ | WP-CLI `litespeed-presets apply basic` 正常工作 |
| .htaccess 指令块写入 | ✅ | `LSCACHE` / `NON_LSCACHE` 标记块正常写入 |
| X-LiteSpeed-Cache 响应头 | ✅ | 页面缓存命中时返回 `x-litespeed-cache: hit` |
| Cache-Control / Expires | ✅ | 静态资源正确返回缓存头 |
| gzip / brotli 压缩 | ✅ | OLS 原生压缩对 > 300B 文件生效，返回 `content-encoding: br` |
| Vary 头 | ✅ | 压缩生效时 OLS 自动添加 `vary: Accept-Encoding` |
| 站点稳定性 | ✅ | 插件启用后首页正常返回 200 |

**结论：完全兼容。** LSCache 是 LiteSpeed 原生插件，与 OLS 配合最佳。

### WP-Optimize 4.5.0

| 测试项 | 结果 | 详情 |
|--------|------|------|
| 插件安装与激活 | ✅ | 正常安装 |
| .htaccess 规则写入 | ⚠️ | WP-Optimize 在非 Apache 环境下不自动写入 .htaccess，需手动注入 |
| ExpiresActive / ExpiresByType | ✅ | 手动注入后模块正确解析并执行 |
| ExpiresDefault | ⚠️ | 对不在 OLS 全局 `expiresByType` 列表中的 MIME 类型（如 `text/plain`），模块的 ExpiresDefault 可能不生效 |
| Cache-Control 头 | ✅ | 静态 CSS/JS 正确返回 |
| gzip 压缩 | ✅ | OLS 原生压缩生效 |
| 站点稳定性 | ✅ | 插件启用后首页正常返回 200 |

**结论：基本兼容。** 需要手动注入 .htaccess 规则（插件不会自动写入），ExpiresDefault 对部分 MIME 类型有限制。

### W3 Total Cache 2.9.1

| 测试项 | 结果 | 详情 |
|--------|------|------|
| 插件安装与激活 | ✅ | WP-CLI `w3-total-cache option set` 正常工作 |
| Page Cache rewrite 规则 | ⚠️ | W3TC 在 OLS 下不写入 `Disk: Enhanced` 模式的 rewrite 规则，页面缓存退化为 PHP 层面处理 |
| Browser Cache（ExpiresByType） | ✅ | W3TC 写入的 ExpiresByType 规则被模块正确解析，覆盖 ≥ 5 种 MIME 类型 |
| Cache-Control / Expires 头 | ✅ | 静态资源正确返回 |
| Vary 头 | ✅ | 压缩生效时 OLS 自动添加 |
| ETag 移除 | ⚠️ | `Header unset ETag` + `FileETag None` 不生效，OLS 原生管理 ETag |
| gzip 压缩 | ✅ | OLS 原生压缩生效 |
| Minify rewrite 规则 | ⚠️ | W3TC 在 OLS 下不写入 minify rewrite 规则，minify 退化为 PHP 层面处理 |
| 站点稳定性 | ✅ | 插件启用后首页正常返回 200 |

**结论：大部分兼容。** Browser Cache（Expires/Cache-Control）完全工作。Page Cache 和 Minify 的 rewrite 规则不会被 W3TC 自动写入（W3TC 检测到非 Apache 环境），但功能通过 PHP 层面降级处理，不影响站点正常运行。

---

## 四、WordPress 安全/加固插件兼容性

### All In One WP Security 5.4.6

| 测试项 | 结果 | 详情 |
|--------|------|------|
| `<Files wp-config.php>` 保护 | ✅ | 返回 403 Forbidden |
| `Options -Indexes` 目录浏览禁止 | ✅ | 返回 403 或 404 |
| `Header always set X-Content-Type-Options` | ✅ | 安全头正确添加 |
| `Header always set X-Frame-Options` | ✅ | 安全头正确添加 |

**结论：完全兼容。**

### Sucuri Security

| 测试项 | 结果 | 详情 |
|--------|------|------|
| `<Files wp-config.php>` 保护 | ✅ | 返回 403 Forbidden |
| `<Files readme.html>` 保护 | ✅ | 返回 403 Forbidden |
| 安全头（X-Content-Type-Options / X-Frame-Options） | ✅ | 正确添加 |
| `Options -Indexes` 目录浏览禁止 | ✅ | 返回 403 或 404 |
| `<FilesMatch>` 阻止 wp-includes PHP 执行 | ⚠️ | 不生效 — OLS 将 `.php` 请求路由到 LSPHP handler，早于模块 ACL hook |
| 站点稳定性 | ✅ | 插件启用后首页正常返回 200 |

**结论：大部分兼容。** `<Files>` 精确匹配规则完全工作，但 `<FilesMatch>` 对 `.php` 文件的 ACL 限制不生效（见下方 OLS 行为说明）。

### Wordfence

| 测试项 | 结果 | 详情 |
|--------|------|------|
| `<Files .user.ini>` 保护 | ✅ | 返回 403 Forbidden |
| `<FilesMatch>` 阻止敏感扩展名（.sql/.log/.bak） | ⚠️ | 不生效 — OLS 直接提供静态文件，不经过模块 |
| `Header set X-XSS-Protection` | ✅ | 安全头正确添加 |
| 站点稳定性 | ✅ | 插件启用后首页正常返回 200 |

**结论：大部分兼容。** `<Files>` 精确匹配和 Header 指令完全工作，但 `<FilesMatch>` 对静态文件扩展名的 ACL 限制不生效（见下方 OLS 行为说明）。

---

## 4.1、WordPress SEO 插件兼容性

### Yoast SEO

| 测试项 | 结果 | 详情 |
|--------|------|------|
| 站点稳定性 | ✅ | 插件启用后首页正常返回 200 |
| Sitemap rewrite（/sitemap_index.xml） | ✅ | OLS 原生 rewrite 正确路由到 WordPress |
| X-Robots-Tag 响应头 | ✅ | 模块 `Header set` 指令正确添加 |
| HTML meta 标签（og:locale 等） | ✅ | Yoast `wpseo_head` action 正确输出 og:locale、og:type、og:site_name、twitter:card、JSON-LD schema（通过 PHP 层面验证） |

**结论：完全兼容。** Yoast 主要通过 PHP 层面工作（`wpseo_head` action → `wp_head` hook），不依赖 .htaccess 指令。Sitemap 通过 OLS 原生 rewrite 正常路由。

> 注意：在 WP-CLI 自动化安装 + Block Theme（如 Twenty Twenty-Five）环境下，Yoast 的 meta 标签可能不出现在 `curl` 抓取的 HTML 中。这是 WordPress Block Theme 渲染管线与 Yoast 前端集成的兼容性问题，与 OLS 或本模块无关。通过 WP-CLI `eval` 直接触发 `wpseo_head` action 可确认 Yoast 输出完全正常（og:locale、og:type、JSON-LD schema 等均正确生成）。在传统主题（Classic Theme）或浏览器中完成 Yoast 初始配置向导后，meta 标签会正常显示。

### Rank Math SEO

| 测试项 | 结果 | 详情 |
|--------|------|------|
| 站点稳定性 | ✅ | 插件启用后首页正常返回 200 |
| Sitemap rewrite（/sitemap_index.xml） | ⚠️ | 返回 404（需要完成初始设置向导） |
| X-Robots-Tag 响应头 | ✅ | 模块 `Header set` 指令正确添加 |
| HTML meta 标签 | ⚠️ | 与 Yoast 相同的 Block Theme 渲染限制（非 OLS 问题） |

**结论：完全兼容。** 与 Yoast 类似，Rank Math 主要通过 PHP 层面工作。Sitemap 需要完成初始设置向导后才可用。

---

## 4.2、WordPress 重定向/URL 管理插件兼容性

### Redirection

| 测试项 | 结果 | 详情 |
|--------|------|------|
| 301 永久重定向 | ✅ | 插件通过 WordPress `init` hook 在 PHP 层面正确执行 301 重定向，返回 `x-redirect-by: redirection` 头 |
| 302 临时重定向 | ✅ | 同上，正确返回 302 |
| 410 Gone | ⚠️ | 返回 404 而非 410 — Redirection 插件自身的时序缺陷（见下方说明） |
| 站点稳定性 | ✅ | 插件启用后首页正常返回 200 |
| Permalink 兼容 | ✅ | 已有的 WordPress 永久链接不受影响 |

**结论：基本兼容。** 301/302 重定向完全工作。410 Gone 不生效是 Redirection 插件自身的问题：WordPress 的 `handle_404()` 在 `send_headers` action 之前调用 `status_header(404)`，而 Redirection 在 `send_headers` 中才注册 `set_header_410` filter，来不及覆盖已发送的 404 状态码。此问题与 OLS 无关，在任何 web server 上都存在。

**注意：** 使用 Redirection 插件时，必须通过 `Red_Item::create()` API 创建规则（而非直接 `$wpdb->insert()`），否则 `match_url` 字段为 NULL 导致 URL 匹配失败。

### Safe Redirect Manager

| 测试项 | 结果 | 详情 |
|--------|------|------|
| 301 重定向 | ✅ | 插件通过 WordPress CPT + `template_redirect` hook 正确执行重定向 |
| 站点稳定性 | ✅ | 插件启用后首页正常返回 200 |
| Permalink 兼容 | ✅ | 已有的 WordPress 永久链接不受影响（首页正常） |

**结论：完全兼容。** SRM 使用 WordPress Custom Post Type 存储重定向规则，通过 `template_redirect` hook 处理，与 OLS 完全兼容。

---

## 4.3、WordPress 图片/静态资源优化插件兼容性

### ShortPixel Image Optimizer

| 测试项 | 结果 | 详情 |
|--------|------|------|
| .htaccess WebP rewrite 规则 | ✅ | `RewriteCond %{HTTP_ACCEPT} image/webp` 规则正确写入 |
| `AddType image/webp` | ✅ | MIME 类型映射正确 |
| 原始图片可访问 | ✅ | 上传的图片正常返回 200 |
| 站点稳定性 | ✅ | 插件启用后首页正常返回 200 |

**结论：完全兼容。** WebP 格式协商通过 OLS 原生 rewrite 引擎处理，`AddType` 由模块正确解析。

### EWWW Image Optimizer

| 测试项 | 结果 | 详情 |
|--------|------|------|
| .htaccess WebP + Expires 规则 | ✅ | WebP rewrite 和 ExpiresByType 规则正确写入 |
| 图片 Expires 头 | ✅ | 图片资源正确返回缓存头 |
| 原始图片可访问 | ✅ | 上传的图片正常返回 200 |
| 站点稳定性 | ✅ | 插件启用后首页正常返回 200 |

**结论：完全兼容。** 与 ShortPixel 类似，WebP 格式协商和 Expires 规则均正常工作。

---

## 4.4、WordPress 防盗链/带宽保护兼容性

### 手动 .htaccess 防盗链规则

| 测试项 | 结果 | 详情 |
|--------|------|------|
| 合法 Referer 访问 | ✅ | 正常返回 200 |
| 外部 Referer 拦截 | ⚠️ | 返回 200 而非 403 — OLS 原生 rewrite 引擎处理 `RewriteCond %{HTTP_REFERER}`，行为可能与 Apache 不同 |
| 无 Referer 访问 | ✅ | 正常返回 200（允许直接访问） |
| 站点稳定性 | ✅ | 规则注入后首页正常返回 200 |

**结论：部分兼容。** 基于 `RewriteCond %{HTTP_REFERER}` 的防盗链规则由 OLS 原生 rewrite 引擎处理，外部 Referer 拦截行为可能与 Apache 不一致。建议使用 OLS 原生的 hotlink protection 配置。

### Htaccess by BestWebSoft

| 测试项 | 结果 | 详情 |
|--------|------|------|
| `<Files xmlrpc.php>` 阻止访问 | ✅ | 返回 403 Forbidden |
| `Header set X-Content-Type-Options` | ✅ | 安全头正确添加 |
| `Options -Indexes` 目录浏览禁止 | ✅ | 返回 403 或 404 |
| 站点稳定性 | ✅ | 插件启用后首页正常返回 200 |

**结论：完全兼容。** 该插件使用的 `<Files>`、`Header`、`Options` 指令均由模块完全支持。

---

## 五、其他应用兼容性

### Nextcloud 27

| 测试项 | 结果 |
|--------|------|
| 登录页面加载 | ✅ |
| .htaccess 解析（IfModule / Header / Options） | ✅ |
| 安全头（X-Content-Type-Options / X-Frame-Options / X-Robots-Tag） | ✅ |
| data 目录访问控制 | ✅ |
| `occ maintenance:update:htaccess` 后规则保持 | ✅ |
| 指令覆盖率 | 69.2%（13 个指令中 9 个支持，4 个 Rewrite 由 OLS 原生处理） |

### Drupal 10.x

| 测试项 | 结果 |
|--------|------|
| 首页加载 | ✅ |
| `<FilesMatch>` 敏感文件保护（.htaccess / web.config → 403） | ✅ |
| Clean URL（rewrite 到 index.php） | ✅ |

### Laravel 10.x

| 测试项 | 结果 |
|--------|------|
| Welcome 页面加载 | ✅ |
| API 路由（/api/test → JSON 响应） | ✅ |

---

## 六、相对于 OLS 原生行为的增强

### 子目录 .htaccess 支持（DirWalker）

OLS 原生只读取 vhost 根目录下的 `.htaccess` 文件（如 `/var/www/abc.com/.htaccess`），不会像 Apache 那样自动遍历子目录中的 `.htaccess`。

本模块通过 DirWalker 组件实现了完整的目录层级遍历：

- 从 `doc_root` 开始，逐级遍历到请求 URI 对应的目标目录
- 在每一级目录都尝试读取并解析 `.htaccess` 文件
- 使用 child-overrides-parent 语义合并所有层级的指令（子目录同名指令覆盖父目录）
- 支持最多 64 层目录深度
- 内置 LRU 缓存 + mtime 校验，避免重复解析

**示例：** 请求 `/blog/2024/post.php` 时，模块会依次检查并合并：
1. `/var/www/abc.com/.htaccess`
2. `/var/www/abc.com/blog/.htaccess`
3. `/var/www/abc.com/blog/2024/.htaccess`

这使得 WordPress 子目录安装、Nextcloud data 目录保护等场景可以像 Apache 一样使用分层 `.htaccess` 配置。

---

## 七、已知限制与 OLS 差异

### 1. 静态文件压缩的最小文件大小

OLS 的 `gzipMinFileSize` 默认为 300 字节。小于此值的静态文件不会被压缩，也不会返回 `Content-Encoding` 和 `Vary: Accept-Encoding` 头。这不是模块的问题，而是 OLS 服务器级别的行为。

**影响：** 极小的 CSS/JS 文件不会被压缩。
**解决方案：** 生产环境中的 CSS/JS 文件通常远大于 300 字节，不受影响。

### 2. ETag 无法通过 .htaccess 禁用

OLS 原生管理 ETag 生成，`FileETag None` 和 `Header unset ETag` 对 OLS 生成的 ETag 无效。

**影响：** W3TC 等插件的 "Remove ETag" 功能不生效。
**解决方案：** ETag 本身不影响功能，现代 CDN 通常会自行处理 ETag。

### 3. ExpiresDefault 对部分 MIME 类型不生效

当 OLS 全局配置了 `expiresByType`（如 `text/css=A604800`），全局配置优先于 .htaccess 模块的 `ExpiresDefault`。对于不在全局列表中的 MIME 类型（如 `text/plain`），ExpiresDefault 可能不被触发。

**影响：** 少数非常见 MIME 类型可能没有 Expires 头。
**解决方案：** 在 OLS `httpd_config.conf` 中配置全局 `expiresByType` 覆盖所需类型。

### 4. W3TC / WP-Optimize 不自动写入 .htaccess 规则

这两个插件检测到非 Apache 环境时，不会自动写入 rewrite 和 browser cache 规则到 .htaccess。

**影响：** Page Cache 的 `Disk: Enhanced` 模式（绕过 PHP 直接命中静态 HTML）不可用，退化为 PHP 层面缓存。
**解决方案：** 手动注入所需的 .htaccess 规则，或使用 LiteSpeed Cache（原生支持 OLS）。

### 5. Rewrite 指令执行模式（Full vs Thin）

自 v2.x 起，`RewriteEngine`、`RewriteRule`、`RewriteCond`、`RewriteBase`、`RewriteOptions` 均由 LiteHTTPD 支持：
- **LiteHTTPD-Full**（带 `0002-lsiapi-rewrite.patch` 的 OLS 1.9.6）：自动识别 ABI 标记并走 OLS 原生 rewrite fast-path。
- **LiteHTTPD-Thin**（原版 OLS）：由模块内置的 PCRE2 重写引擎直接执行（v2.9.0 已支持 Apache 2.4 `[QSD]` 优先语义与链式 `path`/`query` 原子同步）。

### 6. `<FilesMatch>` 对 PHP 与静态文件的 ACL 保护

> **历史说明（v1.0 → v2.x 已修复）**：早期 v1.0 仅在 `RCVD_REQ_HEADER` 阶段挂载 hook；当前版本通过 `LSI_HKPT_URI_MAP` 阶段在映射前执行 ACL 与 `<Files>`/`<FilesMatch>` 检查，静态文件（`.sql`/`.log`/`.bak`）与 `.php` 均受模块 ACL 保护。对于更高性能的全局规则，仍可配合 OLS 原生 Context 配置使用。

### 7. PHP 层面重定向插件的 410 Gone 限制

Redirection 插件的 410 Gone 功能存在时序缺陷：WordPress 的 `WP::main()` 方法先调用 `handle_404()`（设置 `status_header(404)`），再调用 `send_headers()`（触发 `do_action('send_headers')`）。Redirection 在 `send_headers` action 中才注册 `set_header_410` filter，但此时 404 状态码已经发送，无法被覆盖。

**影响：** Redirection 插件的 410 Gone 规则实际返回 404。
**解决方案：** 使用模块的 `Redirect gone /path` 指令（在 .htaccess 层面直接返回 410），或使用 `ErrorDocument 410` 配合自定义错误页。

### 9. 基于 HTTP_REFERER 的防盗链规则行为差异

通过 `RewriteCond %{HTTP_REFERER}` 实现的防盗链规则由 OLS 原生 rewrite 引擎处理，其行为可能与 Apache 的 mod_rewrite 不完全一致。测试中发现外部 Referer 未被正确拦截。

**影响：** 基于 .htaccess rewrite 的防盗链保护可能不可靠。
**解决方案：** 使用 OLS 原生的 Hotlink Protection 配置（在 vhconf.conf 的 `hotlinkCtrl` 部分）。

---

## 八、技术架构与内部实现

### 请求处理流程

模块注册两个 LSIAPI hook，按以下顺序执行指令：

**请求阶段（`LSI_HKPT_RCVD_REQ_HEADER`，优先级 100）：**
1. 访问控制 — `Order` / `Allow from` / `Deny from`（命中 deny 立即返回 403）
2. Apache 2.4 Require — `Require all/ip/not ip`（命中 deny 立即返回 403）
3. `<Files>` 块内的 ACL — 精确文件名匹配后执行子指令
4. `<Limit>` / `<LimitExcept>` — HTTP 方法限制
5. HTTP Basic 认证 — `AuthType` + `AuthUserFile` + `Require valid-user`（失败返回 401）
6. 重定向 — `Redirect` / `RedirectMatch`（首次匹配立即返回，短路执行）
7. PHP 配置 — `php_value` / `php_flag` / `php_admin_value` / `php_admin_flag`
8. 环境变量 — `SetEnv` / `SetEnvIf` / `BrowserMatch`
9. 暴力破解防护 — `BruteForceProtection` 系列
10. Options — `Options ±Indexes ±FollowSymLinks` 等
11. DirectoryIndex — `DirectoryIndex` 文件列表

**响应阶段（`LSI_HKPT_SEND_RESP_HEADER`，优先级 100）：**
1. Header / RequestHeader — 所有响应头和请求头修改指令
2. `<Files>` 块内的 Header — 精确文件名匹配后执行子 Header 指令
3. `<FilesMatch>` 条件块 — 正则匹配后执行子指令
4. Expires — `ExpiresActive` / `ExpiresByType` / `ExpiresDefault`（同时生成 `Cache-Control: max-age`）
5. ErrorDocument — 匹配当前响应状态码时执行
6. AddType / ForceType / AddEncoding / AddCharset — MIME 类型和编码
7. AddHandler / SetHandler — 处理器映射

### 缓存系统

| 参数 | 值 |
|------|-----|
| 哈希算法 | djb2 |
| 默认桶数 | 64 |
| 每条目内存上限 | 2 KB |
| 失效策略 | mtime 比对（文件修改时间变化即失效） |
| 冲突解决 | 链地址法（separate chaining） |

缓存以文件绝对路径为 key，存储解析后的指令链表。每次请求时 DirWalker 对每一级目录的 `.htaccess` 先查缓存，命中且 mtime 未变则直接使用，否则重新读取并解析。

### 暴力破解防护

| 参数 | 默认值 |
|------|--------|
| 最大 IP 记录数 | 1024 |
| 允许尝试次数 | 10 |
| 时间窗口 | 300 秒 |
| 节流延迟 | 1000 ms |
| 存储路径 | `/dev/shm/ols/`（共享内存） |

支持的指令：
- `BruteForceProtection On/Off` — 启用/禁用
- `BruteForceAllowedAttempts N` — 允许尝试次数
- `BruteForceWindow N` — 时间窗口（秒）
- `BruteForceAction block/throttle` — 超限动作
- `BruteForceThrottleDuration N` — 节流延迟（毫秒）
- `BruteForceXForwardedFor On/Off` — 使用 X-Forwarded-For 头获取真实 IP（代理场景）
- `BruteForceWhitelist <CIDR-list>` — IP 白名单（空格/逗号分隔的 CIDR 列表）
- `BruteForceProtectPath <path>` — 仅保护指定路径前缀（最多 32 个路径）

### 内部限制

| 限制项 | 值 |
|--------|-----|
| 最大目录遍历深度 | 64 层 |
| 最大路径长度 | 4096 字节 |
| IfModule 最大嵌套深度 | 16 层 |
| RedirectMatch 最大捕获组 | 10 个（`$0`~`$9`） |
| RedirectMatch 最大 URL 长度 | 4096 字节 |
| htpasswd 行缓冲区 | 512 字节 |
| Base64 解码缓冲区 | 256 字节 |
| BruteForce 最大保护路径数 | 32 个 |
| IP 地址字符串最大长度 | 46 字节（兼容 IPv6 格式） |

### 错误处理

- 语法错误的行被跳过并记录 `WARN` 日志，不中断解析
- 未闭合的容器块（`<FilesMatch>`、`<Files>`、`<IfModule>`、`<RequireAny>`、`<RequireAll>`、`<Limit>`）被丢弃并记录 `WARN` 日志
- 指令执行失败时记录 `WARN` 日志，大多数错误不中断请求处理
- 缓存初始化失败记录 `ERROR` 日志并返回模块加载失败
- 共享内存初始化失败记录 `WARN` 日志，暴力破解防护降级为禁用（非致命）
- 成功应用的指令记录 `DEBUG` 日志

---

## 九、推荐配置

### 9.1 httpd_config.conf（全局配置）

以下是使用 litehttpd_htaccess 模块时推荐的 OLS 全局配置：

```apacheconf
# =============================================================================
# OLS 全局配置 — 针对 litehttpd_htaccess 模块优化
# =============================================================================

serverName                my-server
user                      nobody
group                     nogroup
priority                  0
autoRestart               1
chrootPath                /
enableChroot              0
inMemBufSize              60M
swappingDir               /tmp/lshttpd/swap
autoFix503                1
gracefulRestartTimeout    300
mime                      conf/mime.properties
showVersionNumber         0
adminEmails               admin@example.com

# ---------------------------------------------------------------------------
# 日志配置
# 生产环境建议 logLevel WARN；调试模块时可临时改为 DEBUG
# ---------------------------------------------------------------------------
errorlog /usr/local/lsws/logs/error.log {
  logLevel                WARN
  debugLevel              0
  rollingSize             10M
  enableStderrLog         1
}

accesslog /usr/local/lsws/logs/access.log {
  rollingSize             10M
  keepDays                30
  compressArchive         1
}

# ---------------------------------------------------------------------------
# 【必须】加载 litehttpd_htaccess 模块
# ls_enabled 1 表示模块启用
# ---------------------------------------------------------------------------
module litehttpd_htaccess {
  ls_enabled              1
}

# ---------------------------------------------------------------------------
# 【推荐】LSPHP 外部处理器配置
# litehttpd_htaccess 的 php_value/php_flag 指令通过 LSIAPI 传递给 LSPHP，
# 需要正确配置 extprocessor 才能生效。
# ---------------------------------------------------------------------------
extprocessor lsphp {
  type                    lsapi
  address                 uds://tmp/lshttpd/lsphp.sock
  maxConns                10
  env                     PHP_LSAPI_CHILDREN=10
  env                     LSAPI_AVOID_FORK=200M
  initTimeout             60
  retryTimeout            0
  persistConn             1
  respBuffer              0
  autoStart               2
  path                    /usr/local/lsws/lsphp/bin/lsphp
  backlog                 100
  instances               1
  priority                0
  memSoftLimit            2047M
  memHardLimit            2047M
  procSoftLimit           1400
  procHardLimit           1500
}

# ---------------------------------------------------------------------------
# 【推荐】脚本处理器映射
# 将 .php 文件路由到 LSPHP
# ---------------------------------------------------------------------------
scripthandler {
  add                     lsapi:lsphp php
}

# ---------------------------------------------------------------------------
# 【推荐】压缩配置
# enableGzipCompress 1  — 启用 gzip 压缩
# enableBrCompress   4  — 启用 brotli 压缩（优先级高于 gzip）
# enableDynGzipCompress 1 — 对动态 PHP 响应也启用压缩
# gzipMinFileSize    300 — 小于 300 字节的文件不压缩
#
# 注意：.htaccess 中的 mod_deflate 指令（AddOutputFilterByType DEFLATE）
# 由 OLS 原生压缩引擎替代，不经过模块处理。
# ---------------------------------------------------------------------------
tuning {
  enableGzipCompress      1
  enableBrCompress        4
  enableDynGzipCompress   1
  gzipMinFileSize         300
}

# ---------------------------------------------------------------------------
# 【推荐】全局 Expires 配置
# OLS 全局 expiresByType 优先于 .htaccess 中的 ExpiresDefault。
# 建议在此处覆盖常见静态资源类型，确保缓存头一致。
#
# 格式：MIME类型=A秒数（A 表示 access time，即从访问时间开始计算）
# 604800 = 7 天，31536000 = 1 年
# ---------------------------------------------------------------------------
expires {
  enableExpires           1
  expiresByType           text/css=A604800, application/javascript=A604800, application/x-javascript=A604800, image/gif=A604800, image/jpeg=A604800, image/png=A604800, image/webp=A604800, image/svg+xml=A604800, image/x-icon=A604800, application/font-woff=A604800, application/font-woff2=A604800
}

# ---------------------------------------------------------------------------
# Listener 配置
# ---------------------------------------------------------------------------
listener Default {
  address                 *:80
  secure                  0
  map                     my-vhost *
}

# ---------------------------------------------------------------------------
# Virtual Host 配置
# ---------------------------------------------------------------------------
virtualhost my-vhost {
  vhRoot                  /var/www/vhosts/my-site
  configFile              conf/vhosts/my-site/vhconf.conf
  allowSymbolLink         1
  enableScript            1
  restrained              0
}
```

### 9.2 vhconf.conf（虚拟主机配置）

```apacheconf
# =============================================================================
# OLS 虚拟主机配置 — 针对 litehttpd_htaccess 模块优化
# =============================================================================

docRoot                   /var/www/vhosts/my-site/html

# ---------------------------------------------------------------------------
# 【必须】enableRewrite 1 — 启用 rewrite 引擎
# WordPress 永久链接、Drupal Clean URL 等依赖此设置。
# OLS 原生 rewrite 引擎处理 .htaccess 中的 RewriteRule/RewriteCond。
# ---------------------------------------------------------------------------
enableRewrite             1

# ---------------------------------------------------------------------------
# 【必须】allowOverride 255 — 允许 .htaccess 覆盖所有指令
# 这是 litehttpd_htaccess 模块正常工作的前提条件。
# 255 = 所有类别（AuthConfig + FileInfo + Indexes + Limit + Options）
# 如果设为 0，模块将无法读取和执行 .htaccess 指令。
# ---------------------------------------------------------------------------
allowOverride             255

# ---------------------------------------------------------------------------
# 【推荐】autoIndex 0 — 禁用自动目录索引
# 配合 .htaccess 中的 Options -Indexes 使用。
# ---------------------------------------------------------------------------
autoIndex                 0

# ---------------------------------------------------------------------------
# 【必须】rewrite 块 — 启用 vhost 级别的 rewrite
# ---------------------------------------------------------------------------
rewrite  {
  enable                  1
}

# ---------------------------------------------------------------------------
# 【推荐】根 Context 配置
# allowBrowse 1 — 允许浏览文件
# rewrite enable 1 — 在 context 级别启用 rewrite
# ---------------------------------------------------------------------------
context / {
  allowBrowse             1
  location                /var/www/vhosts/my-site/html
  rewrite  {
    enable                1
  }
}

# ---------------------------------------------------------------------------
# 【推荐】PHP 脚本处理器（如果全局未配置）
# ---------------------------------------------------------------------------
scripthandler {
  add                     lsapi:lsphp php
}

# ---------------------------------------------------------------------------
# 【可选】敏感文件访问控制
# 由于 <FilesMatch> 对 .php 和静态文件的 ACL 限制在 OLS 下不生效，
# 建议使用 OLS 原生 Context 配置来限制敏感目录/文件的访问。
# ---------------------------------------------------------------------------
# 示例：阻止 wp-includes 目录中的 PHP 直接执行
# context /wp-includes/ {
#   allowBrowse           1
#   location              /var/www/vhosts/my-site/html/wp-includes
#   enableScript          0
# }

# 示例：阻止上传目录中的 PHP 执行
# context /wp-content/uploads/ {
#   allowBrowse           1
#   location              /var/www/vhosts/my-site/html/wp-content/uploads
#   enableScript          0
# }

# ---------------------------------------------------------------------------
# 【可选】Hotlink Protection（防盗链）
# 由于 .htaccess 中基于 RewriteCond %{HTTP_REFERER} 的防盗链规则
# 在 OLS 下行为可能不一致，建议使用 OLS 原生防盗链配置。
# ---------------------------------------------------------------------------
# hotlinkCtrl {
#   enableHotlinkCtrl     1
#   suffixes              gif,jpeg,jpg,png,webp,svg
#   allowDirectAccess     1
#   onlySelf              0
#   allowedHosts          example.com, www.example.com
# }
```

### 9.3 最小必要配置（快速上手）

如果你只想尽快让 litehttpd_htaccess 模块跑起来，只需确保以下三项：

```apacheconf
# httpd_config.conf — 加载模块
module litehttpd_htaccess {
  ls_enabled              1
}
```

```apacheconf
# vhconf.conf — 允许 .htaccess 覆盖 + 启用 rewrite
enableRewrite             1
allowOverride             255
rewrite  {
  enable                  1
}
```

其余配置均为可选优化项，详见下方完整说明。

### 9.4 关键配置项说明

| 配置项 | 位置 | 必要性 | 说明 |
|--------|------|--------|------|
| `module litehttpd_htaccess { ls_enabled 1 }` | httpd_config.conf | 必须 | 加载并启用模块 |
| `allowOverride 255` | vhconf.conf | 必须 | 允许 .htaccess 覆盖所有指令类别，设为 0 则模块完全不工作 |
| `enableRewrite 1` | vhconf.conf | 必须 | 启用 OLS 原生 rewrite 引擎，处理 RewriteRule/RewriteCond |
| `rewrite { enable 1 }` | vhconf.conf | 必须 | 在 vhost 和 context 级别启用 rewrite |
| `allowSymbolLink 1` | httpd_config.conf (virtualhost) | 推荐 | 允许符号链接。模块的 `Options FollowSymLinks` 通过 `lsi_session_set_dir_option()` 设置，需要 OLS 层面允许符号链接才能生效 |
| `enableScript 1` | httpd_config.conf (virtualhost) | 推荐 | 允许脚本执行。模块的 `php_value`/`php_flag` 指令通过 `lsi_session_set_php_ini()` 传递给 LSPHP，需要此项启用 |
| `enableGzipCompress 1` | httpd_config.conf | 推荐 | 启用 gzip 压缩（替代 .htaccess 中的 mod_deflate） |
| `enableBrCompress 4` | httpd_config.conf | 推荐 | 启用 brotli 压缩，比 gzip 更高效 |
| `enableDynGzipCompress 1` | httpd_config.conf | 推荐 | 对 PHP 动态响应也启用压缩 |
| `gzipMinFileSize 300` | httpd_config.conf | 推荐 | 小于 300 字节的文件不压缩，避免压缩开销大于收益 |
| `expires { enableExpires 1 }` | httpd_config.conf | 推荐 | 启用全局 Expires，与模块的 ExpiresByType 协同工作 |
| `autoIndex 0` | vhconf.conf | 推荐 | 禁用目录索引，配合 `Options -Indexes` |
| `scripthandler { add lsapi:lsphp php }` | httpd_config.conf 或 vhconf.conf | 推荐 | PHP 处理器映射，模块的 php_value/php_flag 依赖此配置 |

### 9.5 OLS 全局配置与 .htaccess 指令的优先级关系

| .htaccess 指令 | OLS 全局配置 | 优先级 | 说明 |
|----------------|-------------|--------|------|
| `ExpiresByType` | `expires { expiresByType }` | OLS 全局优先 | 对于同一 MIME 类型，OLS 全局配置的 Expires 优先于 .htaccess 模块设置 |
| `ExpiresDefault` | `expires { expiresByType }` | OLS 全局优先 | 如果 MIME 类型已在全局 expiresByType 中定义，ExpiresDefault 不生效 |
| `AddOutputFilterByType DEFLATE` | `enableGzipCompress` | OLS 全局替代 | OLS 原生压缩引擎替代 mod_deflate，.htaccess 中的 DEFLATE 指令被忽略 |
| `FileETag None` | OLS 原生 ETag | OLS 控制 | OLS 自行管理 ETag 生成，无法通过 .htaccess 禁用 |
| `Header set/append/unset` | 无冲突 | 模块执行 | 模块通过 LSIAPI 设置响应头，与 OLS 全局配置不冲突 |
| `RewriteRule/RewriteCond` | `enableRewrite` | OLS 原生处理 | 由 OLS rewrite 引擎直接处理，不经过模块 |
| `Options -Indexes` | `autoIndex` | 协同工作 | 两者都可以禁用目录索引，建议同时设置 |

### 9.6 缓存插件推荐

| 优先级 | 插件 | 兼容性 | 说明 |
|--------|------|--------|------|
| 1 | LiteSpeed Cache | 完全兼容 | OLS 原生插件，自动利用 LSCache 引擎，无需手动配置 .htaccess |
| 2 | W3 Total Cache | 大部分兼容 | Browser Cache（Expires/Cache-Control）完全工作；Page Cache 和 Minify 通过 PHP 层面降级 |
| 3 | WP-Optimize | 基本兼容 | 需手动注入 .htaccess 规则，适合简单场景 |

### 9.7 运行环境依赖

以下是模块正常运行所需的操作系统和文件系统层面的条件：

| 依赖项 | 说明 | 影响 |
|--------|------|------|
| `/dev/shm/ols/` 目录 | 暴力破解防护（BruteForceProtection）使用此路径存储 IP 追踪记录。模块初始化时调用 `shm_init("/dev/shm/ols/", 1024)`。如果目录不存在或不可写，SHM 初始化失败，暴力破解防护自动降级为禁用（非致命错误） | 仅影响 BruteForceProtection 功能 |
| OLS 运行用户对 `docRoot` 的读权限 | 模块通过 `stat()` + `fopen()` 读取各级目录的 `.htaccess` 文件。OLS 进程用户（通常是 `nobody`）必须有读权限 | 无读权限则该级 .htaccess 被跳过 |
| OLS 运行用户对 `AuthUserFile` 的读权限 | HTTP Basic 认证需要读取 htpasswd 文件。文件不存在或无权限时返回 500 | 仅影响 AuthType Basic 功能 |
| `libcrypt` 库 | `crypt_r()` 函数用于 htpasswd 密码验证，需要系统安装 libcrypt | 仅影响 AuthType Basic 功能 |

### 9.8 OLS accessControl 与模块 ACL 的关系

OLS 自身在 `vhconf.conf` 中支持 `accessControl` 配置（IP 黑白名单）。这个检查在 LSIAPI hook 之前执行，即 OLS 原生 `accessControl` 优先于模块的 `Order`/`Allow`/`Deny`/`Require` 指令。

```apacheconf
# vhconf.conf — OLS 原生访问控制（优先于模块 ACL）
accessControl {
  allow                   ALL
  deny                    192.168.1.100
}
```

**优先级链：** OLS accessControl → 模块 ACL（Order/Allow/Deny） → 模块 Require → 模块 AuthType Basic

如果 OLS `accessControl` 已经拒绝了请求，模块的 hook 不会被调用。反之，如果 OLS 放行了请求，模块的 .htaccess ACL 规则仍然可以进一步限制访问。

### 9.9 PHP 配置优先级

模块通过 `lsi_session_set_php_ini()` 将 `php_value`/`php_flag` 传递给 LSPHP。OLS 自身也支持在 `vhconf.conf` 中通过 `phpIniOverride` 设置 PHP 配置：

```apacheconf
# vhconf.conf — OLS 原生 PHP 配置覆盖
phpIniOverride {
  php_value memory_limit 256M
  php_value upload_max_filesize 50M
}
```

**优先级（从低到高）：**
1. `php.ini` 全局配置
2. OLS `phpIniOverride`（vhconf.conf）
3. 模块 `php_value` / `php_flag`（.htaccess）
4. 模块 `php_admin_value` / `php_admin_flag`（.htaccess）

.htaccess 中的 `php_value` 会覆盖 OLS `phpIniOverride` 中的同名设置。模块内置了 PHP_INI_SYSTEM 黑名单保护，`php_value` 无法设置 `allow_url_include`、`disable_functions`、`open_basedir` 等敏感项（但 `php_admin_value` 不受此限制）。

### 9.10 模块安装步骤

```bash
# 1. 编译模块（需要 CMake 3.10+ 和 C 编译器）
cmake -B build -S .
cmake --build build -j$(nproc)

# 2. 复制 .so 到 OLS 模块目录
cp build/litehttpd_htaccess.so /usr/local/lsws/modules/

# 3. 在 httpd_config.conf 中加载模块
# 添加以下内容：
#   module litehttpd_htaccess {
#     ls_enabled              1
#   }

# 4. 确保 vhconf.conf 中设置了 allowOverride 255

# 5. 创建暴力破解防护所需的 SHM 目录（可选）
mkdir -p /dev/shm/ols
chown nobody:nogroup /dev/shm/ols

# 6. 重启 OLS
/usr/local/lsws/bin/lswsctrl restart
```

### 9.11 调试与排错

模块的所有日志通过 LSIAPI `lsi_log()` 输出到 OLS 错误日志。调试时建议：

```apacheconf
# httpd_config.conf — 临时开启 DEBUG 日志
errorlog /usr/local/lsws/logs/error.log {
  logLevel                DEBUG
  debugLevel              0
  rollingSize             10M
  enableStderrLog         1
}
```

| 日志级别 | 内容 |
|----------|------|
| `ERROR` | 缓存初始化失败、AuthUserFile 不存在、SHM 分配失败 |
| `WARN` | .htaccess 语法错误、未闭合容器块、htpasswd 文件权限过宽、PHP 黑名单拦截、指令执行失败 |
| `INFO` | 模块初始化/清理成功 |
| `DEBUG` | 每条成功应用的指令、ACL 拒绝详情、无指令时的跳过信息 |

**常见问题排查：**

| 现象 | 可能原因 | 排查方法 |
|------|---------|---------|
| .htaccess 完全不生效 | `allowOverride` 未设为 255 | 检查 `vhconf.conf` 中的 `allowOverride` 值 |
| .htaccess 完全不生效 | 模块未加载 | 检查 `httpd_config.conf` 中是否有 `module litehttpd_htaccess { ls_enabled 1 }` |
| RewriteRule 不工作 | `enableRewrite` 未启用 | 检查 `vhconf.conf` 中 `enableRewrite 1` 和 `rewrite { enable 1 }` |
| php_value 不生效 | 未配置 LSPHP extprocessor | 检查 `httpd_config.conf` 中的 `extprocessor` 和 `scripthandler` |
| php_value 被拒绝 | 设置了黑名单中的敏感项 | 查看 WARN 日志，改用 `php_admin_value` |
| AuthType Basic 返回 500 | htpasswd 文件不存在或无权限 | 检查文件路径和 OLS 运行用户的读权限 |
| BruteForceProtection 不工作 | `/dev/shm/ols/` 不存在 | 创建目录并设置正确权限 |
| Options -Indexes 不生效 | `autoIndex` 未设为 0 | 在 `vhconf.conf` 中设置 `autoIndex 0` |
| `<FilesMatch>` ACL 对 .php 不生效 | OLS 在模块 hook 前路由 PHP | 使用 OLS Context 的 `enableScript 0` 替代 |
| Header 指令不生效 | 请求未到达响应阶段 | 确认请求未被 ACL/Redirect 在请求阶段拦截 |

### 9.12 HTTPS 配置注意事项

模块本身不区分 HTTP 和 HTTPS 请求，所有指令在两种协议下行为一致。HTTPS 的 TLS 终止由 OLS listener 处理：

```apacheconf
# httpd_config.conf — HTTPS listener 示例
listener SSL {
  address                 *:443
  secure                  1
  keyFile                 /etc/letsencrypt/live/example.com/privkey.pem
  certFile                /etc/letsencrypt/live/example.com/fullchain.pem
  map                     my-vhost *
}
```

常见的 HTTPS 相关 .htaccess 规则（如强制 HTTPS 重定向）通常通过 `RewriteCond %{HTTPS}` 实现，这由 OLS 原生 rewrite 引擎处理，不经过模块。模块的 `Header always set Strict-Transport-Security` 等安全头指令在 HTTPS 下正常工作。

### 9.13 多站点 / 多 Virtual Host 配置

每个 virtual host 独立配置 `allowOverride` 和 `enableRewrite`。模块通过 `lsi_session_get_doc_root()` 获取当前请求所属 vhost 的文档根目录，因此不同 vhost 的 .htaccess 互不干扰。

```apacheconf
# httpd_config.conf — 多 vhost 示例
virtualhost site-a {
  vhRoot                  /var/www/vhosts/site-a
  configFile              conf/vhosts/site-a/vhconf.conf
  allowSymbolLink         1
  enableScript            1
}

virtualhost site-b {
  vhRoot                  /var/www/vhosts/site-b
  configFile              conf/vhosts/site-b/vhconf.conf
  allowSymbolLink         1
  enableScript            1
}
```

每个 vhost 的 `vhconf.conf` 都需要独立设置 `allowOverride 255`。缓存和 SHM 是全局共享的（所有 vhost 共用同一个缓存实例和 SHM 存储），缓存以文件绝对路径为 key，不会产生跨 vhost 冲突。


---

## 10. 测试覆盖与质量保证（v2.14.0）

### 10.1 测试概览

LiteHTTPD v2.14.0 实行 C/C++ + Pure-`std` Rust（MSRV `1.75.0`）+ 跨语言 Clang libFuzzer + 真 Apache 2.4 差分一致性 + 真实容器 E2E & PQC 双端口握手五层质量门禁：

| 测试套件 | 规模 | 验证方式 | 状态 |
|---------|------|---------|------|
| 真 Apache 2.4 差分一致性套件 | 76 用例（70 `shared` + 6 `litehttpd_only`） | `tests/e2e/compare/conformance.py` 实测 Apache 2.4 vs OLS（67/70 精确一致 + 3 项有意差异 + 6/6 原生扩展，0 失败） | ✅ 100% 通过 |
| C/C++ 单元 / 属性 / 兼容 / Confconv / Explain 测试 | 1,390 | Debug + ASan/LSan/UBSan (`ctest`) + 399 符号 `.so` 导出冻结 | ✅ 100% 通过 |
| Rust `litehttpd-core`（含 6 模块变异模糊） | 65 | `cargo test --offline --locked`（含 `ubuntu:22.04` `rustc 1.75.0` MSRV） | ✅ 100% 通过 |
| Rust `litehttpd-audit` | 18 | 135 指令完整映射 + `ap_expr` 对齐 + `LHT-EDGE-001/002`/`LHT-OLS-006`/`LHT-AI-001`/`LHT-BOT-001`/`LHT-STRUCT`/`CFG`/`SEC-001` + SARIF 2.1.0 + `explain` 透传 | ✅ 100% 通过 |
| Rust `litehttpd-policy` | 4 | PureEd25519 `.htaccess` 签名/Manifest + RFC 9421 爬虫信任包签名 | ✅ 100% 通过 |
| Rust `litehttpd-firewalld` | 52 | 6 模块拆分 + CIDR 规范/非重叠/保护护栏 + `op_lock` 串行持久化 + 容量上限 + UDS `SO_PEERCRED` + Metrics | ✅ 100% 通过 |
| 跨语言 Clang libFuzzer | 9 目标 | `-DBUILD_FUZZING=ON`（`fuzz_parser`, `fuzz_cidr`, `fuzz_redirect`, `fuzz_rewrite_native`, `fuzz_header`, `fuzz_rust_ffi`, `fuzz_policysig`, `fuzz_aipolicy`, `fuzz_webbotauth`） | ✅ 100% 通过 |
| Release 零警告与栈帧审计 | 全部 C 目标（含 `litehttpd_core_objs` 与 `litehttpd-explain`） | GCC `-O2 -Werror -Werror=frame-larger-than=8192` | ✅ 0 警告 |
| 真实容器矩阵、E2E 与 PQC 门禁 | `E2E-1`–`E2E-15` + `ubuntu:22.04` (MSRV 1.75) + `almalinux:8` (GLIBC 2.28) + `debian:13`/`ubuntu:26.04` PQC 双端口 | 真实 OLS 1.9.6 + 双 `SslContext`（`:7080` + `:8443`）TLS 1.3 `X25519MLKEM768` / `X25519` 回退握手 | ✅ 100% 通过 |

### 10.2 四引擎对照与功能覆盖

| 指令类别 | 兼容状态 | 说明 |
|---------|---------|------|
| Headers / RequestHeader | ✅ 完全兼容 | 含 `edit` / `edit*` / `always` / `env=`；普通 `Header`（`onsuccess`）严格限定在 `2xx`/`304` 生效 |
| Access Control (ACL) / `Require` / `<FilesMatch>` | ✅ 完全兼容 | `URI_MAP` 阶段对静态与 PHP 统一生效；IPv4/IPv6 CIDR + `::ffff:`；64 槽 PCRE2 JIT 缓存 |
| Authentication (`AuthType Basic`) | ✅ 完全兼容 | `$apr1$` / `{SHA}` / `crypt_r` + bcrypt cost 上限 + HMAC 缓存 |
| RewriteRule / RewriteCond / RewriteBase / FallbackResource | ✅ 完全兼容 | Full 模式走 OLS 补丁 fast-path，Thin 模式走内置 PCRE2 引擎（含 `[QSD]` 与原子链式 `path`/`query`） |
| Conditionals (`<If>`/`<ElseIf>`/`<Else>` + `ap_expr`) | ✅ 完全兼容 | Rust `litehttpd-core` 单趟 AST 解析器，支持嵌套 `<Files>`/`<FilesMatch>`/`<Limit>`/`<If>` |
| Redirect / RedirectMatch / ErrorDocument | ✅ 完全兼容 | `URI_MAP` 阶段拦截；`RedirectMatch` 保留查询串并按 RFC 3986 规范插入 `#fragment` 之前（区别于 Apache `mod_alias` 拼接在 `#` 后的行为，属于有意 RFC 3986 规范化） |
| Expires / MIME / `AddDefaultCharset` / LSCache / ESI | ✅ 完全兼容 | `AddDefaultCharset` 仅作用于无 `charset=` 的 `text/plain` 与 `text/html`，统一跨 `<Files>`/`<FilesMatch>`/`<If>` 与子目录 `Off` 合并；Rust 流式 ESI + RFC 9112 Chunked 动态 ESI |
| 5D BotChallenge / ALTCHA v1 / RateLimit / BruteForce | ✅ 完全兼容 | 零 CDN SHA-256 ALTCHA v1 + `litehttpd-firewalld` 单 IP 与 CIDR 内核封禁 |
| PHP Config (`php_value`/`php_flag`) | ✅ Full 完全兼容 / Thin 降级 | Full 模式经 `0001` 补丁直传 LSPHP，含 `PHP_INI_SYSTEM` 黑名单 |

### 10.3 运行测试与审计

```bash
# 1. C/C++ Debug & ASan/LSan/UBSan
cmake -B build -DCMAKE_BUILD_TYPE=Debug && cmake --build build -j$(nproc)
ctest --test-dir build --output-on-failure -j$(nproc)
bash scripts/check-so-exports.sh build/litehttpd_htaccess.so

# 2. Pure-std Rust 测试与 Lint（严格离线 + Cargo.lock v3）
cargo test --offline --locked --manifest-path rust/Cargo.toml --workspace
cargo test --offline --locked --manifest-path firewalld/Cargo.toml

# 3. 跨语言 Clang libFuzzer（9 目标）
cmake -B build-fuzz -G Ninja -DCMAKE_C_COMPILER=clang -DCMAKE_CXX_COMPILER=clang++ \
  -DCMAKE_BUILD_TYPE=RelWithDebInfo -DBUILD_TESTING=OFF -DBUILD_FUZZING=ON
cmake --build build-fuzz -j$(nproc)
ctest --test-dir build-fuzz --output-on-failure -V

# 4. 站点 .htaccess 迁移前静态审计与离线策略模拟
litehttpd-audit --format text --strict /var/www/vhosts/my-site/html
litehttpd-explain --root /var/www/vhosts/my-site/html --uri /api/orders --expect-status 200 --format json
```

### 10.4 生产环境部署建议

1. 迁移前使用 `litehttpd-audit --strict` 扫描站点 `.htaccess`，提前定位不支持的 server-scope 指令、未闭合容器、越界参数与安全隐患（如 `Options +Indexes`、Web 根目录内的 `.htpasswd`）。
2. 优先选用 **LiteHTTPD-Full**（`openlitespeed-litehttpd` RPM/DEB）以获得 OLS 1.9.6 原生 `RewriteEngine`、逐请求 `php_value`、静态 `zstd 1.6.0`、`libmodsecurity 3.0.18` 与默认抗量子 TLS 1.3（`X25519MLKEM768`）。
3. 如需内核级抗爆破与网段封禁，启用 `litehttpd-firewalld.service` 并配置 `LITEHTTPD_FW_PROTECTED_IPS`（支持单 IP 与规范化 CIDR）以及可选的回环 `LITEHTTPD_METRICS_LISTEN=127.0.0.1:9199`。

---

## 11. 性能与优化

### 11.1 性能对比（`v2.14.0` / OLS `1.9.6` 绑核实测）

基于隔离 8 vCPU KVM（`Intel Xeon E-2288G`，4 核服务端 / 4 核 `wrk`，AlmaLinux 9，5 × 20s 中位数，0 socket 错误；完整数据含 Zstd 1.6.0、5D 防御与 TLS 1.3 PQC 见 [基准测试文档](docs/src/content/docs/zh/performance/benchmark.md)）：

| 指标 | Apache 2.4 (`mpm_event`) | **LiteHTTPD-Full `v2.14.0` (OLS 1.9.6)** | 原版 OLS `1.9.6` |
|------|-------------------------:|----------------------------------------:|-----------------:|
| 4 KB 静态文件（无 `.htaccess`） | 72,276 RPS (`67.1 MB`) | **61,353 RPS (`49.3 MB`)** | 197,521 RPS (`46.1 MB`) |
| 4 KB + 4 行 `.htaccess` | 62,754 RPS (P99 `1.38 ms`) | **57,036 RPS (P99 `1.33 ms`, `50.4 MB`)** | N/A（忽略安全/头指令） |
| **4 KB + 200 行 WP `.htaccess`** | 20,509 RPS (P99 `133.24 ms`, `87.1 MB`) | **17,313 RPS (P99 `4.43 ms`, `55.5 MB`)** | N/A（忽略安全/头指令） |
| `RewriteRule [R=301]` | 67,097 RPS | **87,579 RPS (+30.5%)** | 396,150 RPS |
| TLS 1.3 新建握手（`X25519` → `X25519MLKEM768`） | — | `5,617.4 /s` (`0.591 ms`) → **`4,205.8 /s` (`0.816 ms`, `+0.225 ms`)** | — |

### 11.2 缓存与共享内存机制

1. **指令树与 64 槽 PCRE2 JIT 缓存** — 解析后的 `.htaccess` 指令树按 `mtime` 缓存，per-worker `FM_REGEX_CACHE_SLOTS = 64` 与 `HTRE_CACHE_SLOTS = 64` 消除多 `<FilesMatch>` 站点的 JIT 重编译颠簸。
2. **SHM v4 安全状态与无锁指标页** — BruteForce / RateLimit / BotChallenge 状态与 Master-`mmap` `0640` 无锁原子指标页（`/run/litehttpd/metrics.shm`），热路径零系统调用、零锁。

---

## 12. 相关资源

- **在线文档**：https://docs.litehttpd.com/
- **RPM 仓库**：https://rpms.litehttpd.com/
- **变更日志**：[CHANGELOG.md](CHANGELOG.md)
- **工程宪法**：[AGENTS.md](AGENTS.md)
- **OpenLiteSpeed 官方文档**：https://openlitespeed.org/kb/
- **Apache `.htaccess` 文档**：https://httpd.apache.org/docs/2.4/howto/htaccess.html

---

## 13. 更新日志

### v2.14.0 (2026-12-19)
- ✅ 工程模块化与门禁加固：`firewalld/src/main.rs` 拆分为 6 个纯 `std` Rust 模块并新增真实 `rustc 1.75.0` MSRV CI 门禁；`src/mod_htaccess.c` 拆分为 4 个 C11 编译单元 + 隐藏可见性头文件与 399 符号 `.so` 导出基线门禁
- ✅ Apache 2.4 兼容修复与 76 项实时差分套件：修复 `<If>` 嵌套容器（含失败闭合错误传播）、`Header onsuccess`（`2xx`/`304` 语义）、`RedirectMatch` 查询串与 RFC 3986 `#fragment` 保留及 PCRE2 限制 fail-closed、`AddDefaultCharset` 跨容器统一作用域与 `Off` 覆写；实时差分记分板扩充至 76/76 全通过（67/70 精确一致 + 3 项有意差异 + 6/6 原生扩展）
- ✅ 抗量子 TLS 1.3 (`X25519MLKEM768`) 6 处构建门禁 + DEB 双 `SslContext`（`:7080` + `:8443`）运行时握手与 `X25519` 回退门禁
- ✅ 热路径 PCRE2 缓存扩容（`FM_REGEX_CACHE_SLOTS 4 → 64`、`HTRE_CACHE_SLOTS 16 → 64`，200 行 WP `.htaccess` 提速 3.54×）与 OLS `1.9.6` 绑核基准全面刷新

### v2.10.0 (2026-11-30)
- ✅ 补齐 5 项 Apache 2.4 一致性缺口（116 → 120 种 `DIR_*` 指令，0 一致性缺口）：`Require expr`/`not expr`、`<RequireNone>`、`AuthGroupFile` + `Require group`（泛化 `HTACCESS_VHROOT`/`LITEHTTPD_AUTH_ALLOWED_DIRS` 边界保护）、`RedirectPermanent`/`RedirectTemp`（含查询串保留）、`AllowOverride` ∪ `AllowOverrideList`
- ✅ 发布独立 C11 离线策略模拟器 `litehttpd-explain`（与 `litehttpd_htaccess.so` 共享 `litehttpd_core_objs` 对象库，10 阶段追踪、JSON/文本输出、CI 断言门禁、凭据脱敏与 `litehttpd-audit explain` 透传）
- ✅ 建立真实 Apache 2.4 vs 真实 OLS 差分一致性套件（51 用例，44/47 精确一致 + 3 项有意差异，0 失败）与确定性 [COMPATIBILITY_SCOREBOARD.md](COMPATIBILITY_SCOREBOARD.md)，并修复差分测试捕获的 OLS 自定义响应头重复 Bug（`lsi_session_set_resp_header`）

### v2.9.0 (2026-11-30)
- ✅ 全面刷新至 LiteHTTPD v2.9.0（116 种 `DIR_*` 指令、双轨纯 `std` Rust `litehttpd-core` ABI v3）
- ✅ 新增 `litehttpd-firewalld` 管理员分级 IPv4/IPv6 CIDR 封禁与三态 `nftables` 后端、跨语言 6 目标 Clang libFuzzer 与 CI `fuzz-smoke`、内置 Rewrite `[QSD]` 与原子链式同步、`litehttpd-audit` 结构/配置/安全深检
- ✅ 1,296 C/C++ 测试 + 104 Rust 测试 + 6 路 libFuzzer + `E2E-1`–`E2E-12` 全部通过，GCC Release `-O2 -Werror` 0 警告

### v1.0 (2026-02-27)
- ✅ 初始版本发布（59 种指令、808 个测试）

---

**文档版本：** v2.14.0
**最后更新：** 2026-12-19
**项目状态：** ✅ 生产就绪
