---
title: "litehttpd-admin（零 PHP 控制面板）"
description: "LiteHTTPD v3.4.3 Paper Grid 零 PHP HTTPS/UDS 控制面板 — TOTP 2FA、多管理员 RBAC、活跃会话、原生边缘鉴权 UI、8 种 DNS-01 驱动、135 路由 OpenAPI 与 19 个 MCP 工具。"
---

**`litehttpd-admin`** 是 **LiteHTTPD `v3.4.3`** 的可选独立**零 PHP** HTTPS 与 Unix Domain Socket（UDS）控制面板。基于纯标准库 **Go `1.27.5`**（零第三方 Go 依赖、`CGO_ENABLED=0` 静态 ELF）与全新设计的 **Svelte `5` / Vite `8` Paper Grid** 界面，提供 **TOTP 2FA（SVG QR + 恢复码）**、**Schema v2 多管理员 RBAC**（`admin`/`operator`/`viewer` + `site_scope_mode`）、**活跃会话管理与吊销**、**原生边缘鉴权 UI**（`EdgeApiKey`/`EdgeApiKeyHeader`/`EdgeJwtVerify`）、**完整 OpenLiteSpeed `1.9.6` WebAdmin 对等能力**、**Proxy Gateway Pro**（加权负载均衡、响应头预设、OLS 原生与原生边缘鉴权 Access Lists、主动上游健康监控）、零补丁 **`.rtreport` 遥测与 Prometheus 导出**、**Access Log 实时流 SSE**、**多通道告警中心**、**快照 Myers Diff 与脱敏配置导出/导入**、**多版本 LSPHP 切换**、**ACME DNS-01 通配符证书（8 种驱动）与 RFC 6960 OCSP**、**三路 TLS/PQC 一致性审计**、**Systemd 与可选容器发现**、**双层 5D 边缘防御**以及 **AI Agent 自动化生态**（6 作用域 Bearer 令牌、135 路由 OpenAPI 3.1.0、19 工具 `litehttpd-admin mcp` 与 `skills/litehttpd-admin/SKILL.md`）。

:::tip
`litehttpd-admin` 以**独立可选包**形式分发（原生支持 `x86_64` 与 `aarch64`）。安装过程不会强制接管 `7080` 端口；运维人员可按需显式执行 `sudo litehttpd-admin takeover-7080`，并可随时通过 `--revert` 一键回退至原版 WebAdmin。
:::

## `v3.4.0` 全新特性 — TOTP 2FA、多管理员 RBAC、原生边缘鉴权与 8 种 DNS-01 驱动

- **管理员安全与多管理员治理**：
  - **纯 Go 标准库 RFC 6238/4226 TOTP 2FA**：零依赖 ISO/IEC 18004 SVG QR 二维码注册、8×80 位一次性恢复码、独立 `auth_totp.key` AES-256-GCM 密钥箱、带防重放步进跟踪的两阶段 MFA 登录，以及本地恢复命令 `sudo litehttpd-admin reset-totp --user <name>`（立即跨进程吊销活跃会话）。
  - **Schema v2 多管理员 RBAC**：支持 `admin`、`operator`、`viewer` 角色与显式 `site_scope_mode: all | restricted` / `allowed_sites` 站点作用域，末位管理员防删防降级 fail-closed 护栏，强制 **135 路由** `AccessPolicy` 校验，并防止非管理员操作员视图请求仅管理员可用的 `/api/v1/ols/listeners`。
  - **活跃会话查看与即时吊销**：支持查看活跃会话、逐会话吊销或调用 `POST /api/v1/auth/sessions/revoke-others`，通过跨进程 `sessions.lock` 串行化。
- **原生边缘鉴权 UI（`EdgeApiKey`、`EdgeApiKeyHeader`、`EdgeJwtVerify`）**：
  - 将 LiteHTTPD 推进至 **137 种 `DIR_*` 指令**（`v3.4.1+` 安全加固）与 **Rust FFI ABI v7**：统一管理 `# BEGIN LITEHTTPD-EDGE-AUTH` `.htaccess` 托管块，支持 Ed25519（`eddsa:pub:`）与 webroot 外 HS256 JWT（`hs256:file:` 默认仅限 `/etc/litehttpd`，如需 `<olsRoot>/conf` 等目录须通过 `LITEHTTPD_AUTH_ALLOWED_DIRS` 显式开启）、恒定时间 SHA-256 API Key、LSCache 隔离（`Cache-Control: private, no-store`、`X-LiteSpeed-Cache-Control: no-cache`、`Vary`）、SHM v4 `LHTak4` 按 Key 限流（`429 Retry-After`）、Metrics SHM `CL10` 以及脱敏配置包往返导入导出。
- **Explain 差异注释与 8 种 DNS-01 驱动**：
  - 在 Admin Explain 工作台直接展示 Apache 2.4 有意差异注释（`AUTH-08`、`AUTH-13`、`HDR-05`、`REDIRECT-FRAG` 等），支持离线边缘鉴权模拟与全量凭据脱敏。
  - 新增 **Hetzner Cloud DNS**（`api.hetzner.cloud/v1` RRSet API）、**Porkbun v3** 与 **DigitalOcean v2**，内置非破坏性 ACME DNS-01 驱动增至 **8 种**。
- **135 路由 OpenAPI 3.1.0 与 19 个 MCP 工具**：OpenAPI 3.1.0 从 119 条扩展至 **135 条路由**，保持 **19 个 MCP 工具**（默认 16 只读 + 3 可选写入）。

## `v3.3.0` 特性 — Proxy Gateway Pro、可观测性、告警中心、OCSP 与动态白名单

`v3.3.0` 在保持 C11 热路径零改动的前提下全面增强了 `litehttpd-admin` 与 `litehttpd-firewalld`：

- **Proxy Gateway Pro**：
  - **多后端加权负载均衡与响应头预设**：`proxy::<worker>` + `type loadbalancer`，采用 GCD 权重归一化（`<= 32` 槽位、至少保留 1 个启用后端），内置 `strict_security`、`cors_api`、`hide_server` 响应头预设。
  - **OLS 原生 Edge Access Lists**：管理 `vhconf.conf` 的 `realm` 与 `context` `accessControl` 规则，支持 CIDR 预设与自定义网段、HTTP Basic Auth（纯标准库 SHA-512 `$6$` / `$apr1$` crypt）以及哈希存储的 API Key（`lhtk_<8hex>`，明文仅展示一次）。凭据文件 `lht_access.htpasswd` 严格置于 Web docroot 之外（`<olsRoot>/conf/vhosts/<site>/lht_access.htpasswd`，属主 `0:workerGID`，权限 `0640`）。
  - **主动上游健康监控**：在 `405`/`501` 时自动 `HEAD -> GET` 回退，支持真实 24 小时（`288 x 5m`）时间桶历史；默认只读，按站可选开启 `auto_eject`，具备最后存活后端护栏、保存时 ETag/generation 冲突校验、防抖冷却与启动对账。
- **可观测性、告警中心与运维迁移**：
  - **零补丁 OLS `.rtreport` 实时遥测与 Prometheus**：基于 `os.OpenRoot` 的 `.rtreport` 读取器（`/dev/shm/ols/status` 与 `/tmp/lshttpd`，带前后 `(ino, size, mtime)` 与 `EOF` 校验）、三层环形时序（`1h` / `24h` / `7d`）以及标准 Prometheus 导出接口 `GET /api/v1/metrics/prometheus`（`ScopeRead`，1 MiB 上限）。
  - **Access Log 实时流 SSE**：`GET /api/v1/diag/access-log/stream`，支持截断前脱敏（`redact-before-truncate`）、查询串剥离、logrotate FD 排空与全局/单主体并发流上限。
  - **多通道告警中心**：采用独立 `alerts.key` AES-256-GCM 凭据金库，支持 HMAC-SHA256 Webhook、Telegram、Slack、Discord 与强制 TLS/STARTTLS SMTP，内置 5 条规则（证书即将过期、上游宕机、OLS 异常、防御拦截激增、ExtApp WAITQ 积压）。
  - **多文件快照 Diff、事务日志与脱敏配置导出/导入**：支持单文件与多文件快照统一 Myers Diff（`/api/v1/ols/snapshots/{id}/diff`、`/api/v1/ols/snapshots/multi/{id}/diff`）、崩溃安全事务日志 `olsconf_tx_journal.json`，以及零密钥脱敏配置导出/导入（`litehttpd-admin config export|import`，两阶段服务端 HMAC `PreviewToken`、默认 fail-closed `keep_existing`、禁止直接导入原始 OLS 配置）。
- **多版本 PHP、DNS-01、OCSP 与动态白名单**：
  - **多版本 LSPHP 安全探测与定向切换**：`os.OpenRoot` + `lsphp -v` 探测（`litehttpd-admin php list`）、`autoStart 1` 全局池创建及按站切换（`PUT /api/v1/sites/{name}/php`），完整保留现有反代外部处理器。
  - **腾讯云 DNSPod 与 AWS Route53 DNS-01 + RFC 6960 OCSP**：新增纯标准库 **DNSPod（`TC3-HMAC-SHA256`）** 与 **AWS Route53（`SigV4`）** DNS-01 驱动，以及 **RFC 6960 OCSP** 装订与在线吊销验证。
  - **`firewalld` 动态白名单**：持久化至 `whitelist.db`（`0600`），`builtin`/`env` 静态保护不可删除，支持双向 CIDR 重叠与 `parent_ban_conflict` 护栏（`--force` 强制解除父网段封禁），通过 `litehttpd-firewalld allow|unallow|whitelist` 管理。
- **119 路由 OpenAPI 3.1.0 与 19 个 MCP 工具**：OpenAPI 3.1.0 从 80 条扩展至 **119 条路由**，`litehttpd-admin mcp` 从 14 个扩展至 **19 个工具**（默认 16 只读 + 3 可选写入），新增 `litehttpd_rtreport`、`litehttpd_health_status`、`litehttpd_list_snapshots`、`litehttpd_diff_snapshot` 与 `litehttpd_list_alerts`。

## `v3.2.0` 特性 — DNS-01 通配符证书、PQC 审计与 AI Agent 生态

- **ACME DNS-01 通配符与多 SAN 证书**：纯标准库 `dns-01` 签发（`example.com` + `*.example.com`），内置 **Cloudflare**、**阿里云 DNS（`ACS3-HMAC-SHA256`）**与 **Generic Signed Webhook** 三种驱动，凭据由 **AES-256-GCM 金库**（`secrets.key` `0600` + 崩溃安全密钥轮换）加密存储，配合可恢复版本化证书事务与持久化 DNS 清理日志。
- **三路 TLS 与抗量子密钥交换一致性审计**：`POST /api/v1/diag/tls` 同时比对**磁盘 PEM**、**本机 OLS** 与**公网 DNS**，并探测混合/抗量子 TLS 1.3 密钥组（`X25519MLKEM768`、`SecP256r1MLKEM768`、`SecP384r1MLKEM1024`、`MLKEM1024`）。`EnsureListenerDefaultSSL` 自动为全新安全 `*:443` 监听器补齐回退 TLS 证书且保留既有配置。
- **Systemd 与默认关闭的可选容器发现**：常驻零 exec `/proc/<pid>/cgroup` Systemd 单元关联（`litehttpd-admin.service` 配置 `CAP_SYS_PTRACE` 以准确关联跨进程套接字），以及默认关闭（`"container_discovery": false`）的可选 Docker/Podman UDS 容器发现（含 `SO_PEERCRED` 校验）。
- **AI Agent 自动化生态**：
  - **6 作用域最小权限 Bearer API 令牌**（`read`、`diag:read`、`proxy:write`、`cert:write`、`defense:write`、`admin`；修改密码与登出仅限会话）。
  - **权威 135 路由 OpenAPI 3.1.0 规范**（`GET /api/v1/openapi.json` 与 `litehttpd-admin openapi`）。
  - **纯标准库 MCP JSON-RPC 2.0 Stdio 服务器**（`litehttpd-admin mcp`，默认 `--read-only`，16 只读 + 3 可选写入工具）。
  - **官方 Agent Skill**（`skills/litehttpd-admin/SKILL.md`）。
- **可靠性与安全加固**：`ProbeUpstream` 支持 `HEAD 501 -> GET` 零体回退，并引入三策略 `netguard` 出站 SSRF 与云元数据防护（阻断 AWS/阿里云/Azure 元数据端点）。

## `v3.1.0` 特性 — Paper Grid 工作台

- **Paper Grid 界面与零闪烁跟随系统主题**：采用无边框 3 组 8 视图导航（`概览`、`反向代理`、`站点与虚拟主机`、`监听器与后端`、`5D 边缘防御`、`.htaccess 与诊断`、`服务器配置`、`日志与面板`），配备官方 LiteHTTPD Logo、默认跟随系统的 **`System | Light | Dark`** 零闪烁主题（`theme-init.js`，严格 CSP `script-src 'self'`）及 **68 条中英双语行内字段解释（`FieldHint`）**。
- **AI 时代快速反代与诊断**：「两个输入框即可创建反代」（`域名` + `127.0.0.1:端口` / `uds://`），内置 **11 种行为级应用画像**（含 SSE 零缓冲流式 `respBuffer 0` / `initTimeout 300` / `addDefaultCharset off`）、多后端负载均衡（`type loadbalancer`）、按路径上游目标与真实 `strip_prefix` `RewriteRule`、WebSocket 代理路径持久化、`/proc/net/tcp(6)` 本地端口发现（附 AI 服务未鉴权告警，如 Ollama `:11434`），以及带 SSRF 与云元数据防护的实时上游 / SSE 流式 / RFC 6455 WebSocket / 路由预览诊断。
- **完整 OpenLiteSpeed `1.9.6` WebAdmin 对等能力**：基于无损 heredoc CST 与多文件原子事务（`ApplyMulti`，可信根目录隔离、锁内 `ExpectedSHA256` 校验与快照回滚），完整覆盖 8 标签页虚拟主机编辑器、`Listeners & Backends` 增删改查（TLS 1.3 PQC `X25519MLKEM768` 与 HTTP/3 QUIC）及 `Server Config`（含 Gzip、Brotli 与 Zstd `1.6.0` `.lzs` 压缩）。
- **双层 5D 边缘防御**：统一管理 `module litehttpd_htaccess` 全局默认配置（依赖 `v3.1.0` C11 原生 `lsi_confparser_t`）、站点级 `# BEGIN LiteHTTPD 5D Defense` 托管 `.htaccess` 块（5 套预设，无损保留自定义选项），以及通过统一规范路径 `/run/litehttpd-firewalld/firewall.sock` 操控实时 `litehttpd-firewalld` 封禁。
- **Agent 友好 CLI**：原生支持 `proxy add`/`list`/`test`、`sites list` 与 `doctor --json` 结构化输出。

## 为什么采用零 PHP 架构？

- **大幅收敛攻击面**：传统 OLS WebAdmin 依赖内置 `admin_php` 运行时与大量 PHP 脚本托管 `:7080`。`litehttpd-admin` 编译为单一静态 Go 二进制，`go.mod` 零第三方 `require` 依赖，彻底移除运行时 PHP 依赖。
- **原生 LiteHTTPD 遥测**：直接无锁读取 `/run/litehttpd/metrics.shm` Cacheline 0–9，通过 Server-Sent Events（SSE）低开销实时推送指标与日志流。
- **毫秒级策略失效**：在 `.htaccess` 工作台或双层 5D 防御中保存变更后，自动递增 SHM Cacheline 9 中的原子 `policy_epoch`（`LHT_METRICS_FEAT_CL9`），无需重启 OLS 即可让全部 Worker 的 `dir_plan_t` 缓存即时生效。
- **平滑共存与可逆接管**：安装包绝不自动覆盖旧版 `admin_config.conf`，支持随时显式切换或 `--revert` 回退。

## 安装方式

如尚未配置官方 GPG 签名软件源，请先执行：

```bash
curl -fsSL https://rpms.litehttpd.com/setup.sh | sudo bash
```

```bash
# EL 8 / 9 / 10 (RPM)
sudo dnf install -y litehttpd-admin

# Debian 13 / Ubuntu 26.04 (DEB)
sudo apt install -y litehttpd-admin
```

## 首次初始化

1. **（可选）接管旧版 WebAdmin 的 `7080` 端口**：
   ```bash
   sudo litehttpd-admin takeover-7080
   ```
   如需随时恢复已备份的旧版 `admin_config.conf`：
   ```bash
   sudo litehttpd-admin takeover-7080 --revert
   ```

2. **启动并设为开机自启**：
   ```bash
   sudo systemctl enable --now litehttpd-admin
   ```

3. **获取一次性初始化令牌**（仅在终端输出，**绝不**通过 URL 查询参数传递）：
   ```bash
   sudo litehttpd-admin setup-token
   ```

4. **打开控制台完成初始化**：访问 `https://<服务器地址>:7080`，输入终端获取的一次性令牌并设置管理员密码（PBKDF2-SHA256，600,000 次迭代）。

## 工作台导览（8 大视图）

### 1. 概览（实时 SHM 仪表盘与跟随系统主题）

实时推送 **Cacheline 0–9** SSE 指标（吞吐量、`dir_plan_t` / 短 TTL Stat 缓存命中统计、`policy_epoch`、5D 防御拦截、内存与 Worker 状态），支持中英双语即时切换与零闪烁 **`System | Light | Dark`** 主题。

![litehttpd-admin 实时仪表盘（浅色主题，中文）](../../../../assets/admin/dashboard-light-zh.png)

![litehttpd-admin 实时仪表盘（深色主题，英文）](../../../../assets/admin/dashboard-dark-en.png)

### 2. 反向代理（AI 时代快速反代与端口发现）

仅需**两个输入框**（`域名` + `127.0.0.1:端口` 或 `uds://`）即可快速部署生产级反向代理。支持 **11 种应用画像**（`webapp`、`api`、`nextjs`、`ai-chat`、`ai-inference`、`websocket`、`mcp`、`wordpress`、`php-app`、`static`、`spa`）、多后端负载均衡（`type loadbalancer`）、按路由上游目标与真实 `strip_prefix` `RewriteRule`、WebSocket 代理路径持久化。内建 **`/proc/net/tcp(6)` 本地端口发现**，自动标注 AI 服务未鉴权风险（如 Ollama `:11434`）。

![litehttpd-admin 快速反向代理与端口发现（中文）](../../../../assets/admin/proxy-hosts-zh.png)

### 3. 站点与虚拟主机（零漂移发现与 8 标签页详情编辑器）

快速创建静态站点、WordPress、PHP、SPA 与反向代理虚拟主机，内建 **ACME v2 HTTP-01** TLS 自动化与原生/导入 OLS 虚拟主机的零漂移发现。

![litehttpd-admin 站点与虚拟主机列表（英文）](../../../../assets/admin/sites-en.png)

点击任意虚拟主机可进入 **8 标签页详情编辑器**：`General`、`Listeners`、`HTTPS & SSL`（支持版本化自定义 PEM 证书导入）、`Contexts`、`Rewrite`、`WebSocket`、`Expires` 与 `Logs/ACL/Raw`。

![litehttpd-admin 8 标签页虚拟主机详情编辑器（英文）](../../../../assets/admin/vhost-detail-en.png)

### 4. 监听器与后端（TLS 1.3 PQC、HTTP/3 QUIC 与外部处理器）

完整管理 **监听器**（`sslProtocol=24` TLS 1.2+1.3 与 BoringSSL **`X25519MLKEM768`** PQC 能力探测、`enableSpdy=15` HTTP/2 + HTTP/3 QUIC）、**外部处理器**（内置 `backlog <= 100` 钳制校验）与 **脚本处理器**。

![litehttpd-admin 监听器与后端管理（英文）](../../../../assets/admin/traffic-listeners-en.png)

### 5. 5D 边缘防御（双层策略与 `litehttpd-firewalld`）

在同一视图中统一编排三层防护：
1. **全局模块默认策略**：直接编辑 `module litehttpd_htaccess { param ... }`（`HTAccessStatCacheTTL`、`PolicySignMode`、`BotChallenge*`、`ALTCHA*`、`RateLimit`、`BruteForce*`、`AIPolicy*`、`VerifiedBot*`），在 Worker 内直接生效——即使站点无 `.htaccess` 或配置了 `AllowOverride None`。
2. **站点级托管 `.htaccess` 块**：管理 `# BEGIN LiteHTTPD 5D Defense` 区块（内置 5 套预设，无损保留自定义选项）。
3. **实时内核封禁**：通过统一规范路径 `/run/litehttpd-firewalld/firewall.sock` 管理 IPv4/IPv6 `ban` / `unban` / `flush`。

![litehttpd-admin 双层 5D 边缘防御（英文）](../../../../assets/admin/defense-dual-layer-en.png)

![litehttpd-admin 原生边缘鉴权访问控制列表 — EdgeApiKey 与 EdgeJwtVerify（浅色主题，英文）](../../../../assets/admin/admin-v34-edge-auth-light.png)

### 6. `.htaccess` 与诊断工作台

在 `os.OpenRoot` 沙箱边界内编辑站点 `.htaccess`，集成 **`litehttpd-audit`** 静态安全检查、**`litehttpd-explain`** 请求模拟、保存时跨进程 **`policy_epoch`** 即时失效，以及带 SSRF 与云元数据防护的**上游可达性 / SSE 流式 / RFC 6455 WebSocket / 路由预览**诊断工具。

![litehttpd-admin .htaccess 与诊断工作台（英文）](../../../../assets/admin/htaccess-workbench-en.png)

![litehttpd-admin Explain 模拟器与 Apache 2.4 行为差异标注（深色主题，英文）](../../../../assets/admin/admin-v34-explain-parity-dark.png)

### 7. 服务器配置（完整 OLS `1.9.6` 对等与 Zstd `1.6.0`）

通过无损 heredoc CST 与多文件原子事务 `ApplyMulti`（含 `ExpectedSHA256` 锁内校验与快照回滚）安全编辑服务器级配置：**常规**、**压缩与 MIME**（Gzip、Brotli、Zstd `1.6.0` `.lzs` 及 `zstdAutoUpdateStatic` 告警与 `compressibleTypes` 标签选择器）、**调优与 QUIC**、**安全与单客户端限制**、**模块**、**原始配置与快照**。

![litehttpd-admin 服务器配置压缩与 MIME（英文）](../../../../assets/admin/server-compression-en.png)

### 8. 日志与面板

实时查看 OLS 错误/访问日志、面板运行状态、环境能力诊断（含 OLS `>= 1.9.6` 的 `has_pqc` 探测）以及语言与主题偏好设置。

![litehttpd-admin 日志与面板系统视图（英文）](../../../../assets/admin/system-logs-en.png)

![litehttpd-admin 零依赖 SVG 二维码 TOTP 2FA 绑定（浅色主题，英文）](../../../../assets/admin/admin-v34-totp-rbac-light.png)

![litehttpd-admin 活跃会话监控与多管理员 RBAC 权限治理（深色主题，英文）](../../../../assets/admin/admin-v34-sessions-users-dark.png)

## CLI 子命令参考（含 Agent 友好 JSON CLI）

| 命令 | 说明 |
| :--- | :--- |
| `litehttpd-admin serve [--config <path>]` | 启动 HTTPS/UDS 控制面板守护进程（由 systemd 托管） |
| `litehttpd-admin setup-token [--config <path>]` | 打印当前有效的一次性初始化令牌（仅在完成初始化前可用） |
| `litehttpd-admin reset-setup [--config <path>]` | 重新启用初始化流程或解除多次输错导致的锁定 |
| `litehttpd-admin reset-password [--config <path>] [--user admin]` | 在 root 终端本地重置管理员密码 |
| `litehttpd-admin reset-totp --user <name> [--config <path>]` | 禁用 TOTP 2FA、清除恢复码并跨进程立即吊销活跃会话 |
| `litehttpd-admin takeover-7080 [--config <path>] [--revert]` | 显式接管旧版 `admin_php` 的 `7080` 端口，或加 `--revert` 恢复备份 |
| `litehttpd-admin status [--config <path>]` | 查看版本、内嵌 UI 状态与运行状态 |
| `litehttpd-admin proxy add <domain> <target> [--profile ...] [--streaming] [--https auto\|off] [--dry-run] [--json]` | 按指定应用画像校验/预览或原子创建反向代理站点 |
| `litehttpd-admin proxy list [--config <path>] [--json]` | 列出受管的反向代理站点及上游画像 |
| `litehttpd-admin proxy test <domain-or-target> [--sse\|--ws] [--json]` | 执行上游可达性、SSE 零缓冲流式或 RFC 6455 WebSocket 升级实时诊断 |
| `litehttpd-admin sites list [--config <path>] [--json]` | 列出已发现的虚拟主机与站点元数据 |
| `litehttpd-admin doctor [--config <path>] [--json]` | 只读健康诊断（只读打开存储、实时 OLS/模块能力与 PQC 探测） |
| `litehttpd-admin config export [--config <path>] [--out <path>]` | 导出零密钥脱敏配置包 |
| `litehttpd-admin config import --file <path> [--dry-run] [--credential-policy keep_existing\|require_reenter\|clear] [--overwrite <s1,s2>] [--json]` | 预览（服务端 HMAC `PreviewToken`）或应用脱敏配置包（默认 fail-closed `keep_existing`，禁止原始 OLS 导入） |
| `litehttpd-admin php list [--config <path>] [--json]` | 通过 `os.OpenRoot` + `lsphp -v` 安全探测已安装的 LSPHP 版本 |
| `litehttpd-admin openapi [--out <file>]` | 输出权威 135 路由 OpenAPI 3.1.0 JSON 规范 |
| `litehttpd-admin mcp [--read-only=true] [--allow-write]` | 启动纯标准库 19 工具 MCP JSON-RPC 2.0 stdio 服务器（默认 16 只读 + 3 可选写入） |
| `litehttpd-admin version` | 打印构建版本、Go 版本与 `release_webui` 标记 |

自动化示例：

```bash
# 干跑预览 AI 对话 SSE 零缓冲反代配置（不写入磁盘）
sudo litehttpd-admin proxy add chat.example.com 127.0.0.1:8080 \
  --profile ai-chat --streaming --dry-run --json

# 实时检测上游 SSE 零缓冲流式传输
sudo litehttpd-admin proxy test chat.example.com --sse --json

# 只读检查环境与 PQC 能力
sudo litehttpd-admin doctor --json
```

更多运维命令行工具（含 `litehttpd-audit --ols-config`、`litehttpd-explain`、`litehttpd-policy`、`litehttpd-firewalld`）请查阅 [CLI 运维工具链](/zh/ols/cli-tools/)。

## 安全架构

| 层级 | 防护机制 |
| :--- | :--- |
| **运行时与依赖** | 纯标准库 Go `1.27.5`（零 `require` 依赖）、`CGO_ENABLED=0` 静态 ELF、禁止 shell 拼接（固定白名单 `exec.CommandContext`） |
| **本地 IPC 鉴权** | Unix Domain Socket（`/run/litehttpd-firewalld/firewall.sock` / 管理套接字）上强制校验 `SO_PEERCRED` 对端身份 |
| **文件系统隔离** | `os.OpenRoot` 路径边界约束与可信根目录 `ApplyMulti` 多文件原子事务（锁内 `ExpectedSHA256` 校验） |
| **认证与会话** | PBKDF2-SHA256（`600,000` 次迭代）、终端专用一次性初始化令牌（绝不走 URL）、加固 `secret_path_prefix` 下的 SPA `308` 斜杠重定向 |
| **浏览器与 SSRF 防护** | 严格 CSP（`script-src 'self'`）、零闪烁 `theme-init.js`、双提交 CSRF 校验，反代诊断内置 SSRF 与云元数据防护 |
| **系统级加固** | systemd `ProtectSystem=strict` 与最小范围 `ReadWritePaths`（含 `/run/litehttpd-firewalld/firewall.sock`）；已在 **`SELinux Enforcing`** 模式下实测通过（**0 AVC 拒绝**） |

## 方案对比：`litehttpd-admin` vs 旧版 OLS WebAdmin vs LLStack v2.0

| 特性 | `litehttpd-admin`（`v3.4.3`） | 旧版 OLS WebAdmin | [LLStack v2.0](https://www.llstack.com/) |
| :--- | :--- | :--- | :--- |
| **运行时** | 纯标准库 Go `1.27.5`（零 PHP） | 内置 `admin_php`（PHP） | 纯 Go 双进程权限分离 |
| **OLS `1.9.6` WebAdmin 对等** | 完整（8 标签页 VHost、监听器、Zstd 压缩、调优、安全） | 支持 | 完整 |
| **AI 快速反代与 SSE/WS 诊断** | 支持（11 种画像 + 端口发现） | 不支持 | 支持 |
| **实时 SHM CL0–CL9 SSE** | 支持 | 不支持 | 支持 |
| **双层 5D 防御与 `firewalld`** | 支持（`module litehttpd_htaccess` + `.htaccess` + UDS） | 不支持 | 支持 |
| **多文件原子回滚（`ApplyMulti`）** | 支持（`ExpectedSHA256` + 快照） | 手动 | 支持 |
| **Agent 友好 JSON CLI 与 MCP** | 支持（JSON CLI、135 路由 OpenAPI 3.1.0、19 工具 `litehttpd-admin mcp`、`SKILL.md`） | 不支持 | 支持（26 个 MCP 工具） |
| **ACME v2 HTTP-01、DNS-01 与 OCSP** | 内置（通配符 + 8 种 DNS 驱动 + 凭据金库 + RFC 6960 OCSP） | 手动 | 内置 |
| **数据库 / 多版本 PHP / 容灾 / MCP** | 不涉及（专注轻量 Web 管理） | 不支持 | 支持（PostgreSQL、MariaDB、WordPress 工具箱、加密容灾、26 个 MCP 工具） |
| **适用场景** | 轻量单机 LiteHTTPD/OLS 运维与 AI 反代托管 | 旧版兼容 | 全栈企业级 Linux 托管 |

如需数据库、多版本 PHP、加密容灾与 MCP 调度等完整服务器面板能力，请参阅 [控制面板](/zh/ols/control-panels/)。
