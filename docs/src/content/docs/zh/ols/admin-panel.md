---
title: "litehttpd-admin（零 PHP 控制面板）"
description: "LiteHTTPD v3.0.0 可选独立零 PHP HTTPS/UDS 控制面板 — 基于纯标准库 Go 1.27.5 与内嵌 Svelte 5 / Vite 8 双语界面。"
---

**`litehttpd-admin`** 是 **LiteHTTPD `v3.0.0`** 引入的可选独立**零 PHP** HTTPS 与 Unix Domain Socket（UDS）控制面板。基于纯标准库 **Go `1.27.5`**（零第三方 Go 依赖、`CGO_ENABLED=0` 静态 ELF）与内嵌 **`< 67 KB` gzip Svelte `5` / Vite `8`** 中英双语深浅色 UI，为 OpenLiteSpeed 提供更轻量、内存更安全且原生兼容 `SELinux Enforcing` 的现代化控制台。

:::tip
`litehttpd-admin` 以**独立可选包**形式分发（原生支持 `x86_64` 与 `aarch64`）。安装过程不会强制接管 `7080` 端口；运维人员可按需显式执行 `sudo litehttpd-admin takeover-7080`，并可随时通过 `--revert` 一键回退至原版 WebAdmin。
:::

## 为什么采用零 PHP 架构？

- **大幅收敛攻击面**：传统 OLS WebAdmin 依赖内置 `admin_php` 运行时与大量 PHP 脚本托管 `:7080`。`litehttpd-admin` 编译为单一静态 Go 二进制，`go.mod` 零第三方 `require` 依赖，彻底移除运行时 PHP 依赖。
- **原生 LiteHTTPD 遥测**：直接无锁读取 `/run/litehttpd/metrics.shm` Cacheline 0–9，通过 Server-Sent Events（SSE）低开销实时推送指标与日志流。
- **毫秒级策略失效**：在 `.htaccess` 工作台保存变更后自动递增 SHM Cacheline 9 中的原子 `policy_epoch`（`LHT_METRICS_FEAT_CL9`），无需重启 OLS 即可让全部 Worker 的 `dir_plan_t` 缓存即时生效。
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

## 功能导览

### 实时 SHM 仪表盘与双语深浅主题

实时推送 **Cacheline 0–9** SSE 指标（吞吐量、`dir_plan_t` / 短 TTL Stat 缓存命中统计、`policy_epoch`、5D 防御拦截、内存与 Worker 状态），内建 OLS 错误日志实时流、中英双语即时切换与深色/浅色主题。

![litehttpd-admin 实时仪表盘（深色主题，中文）](../../../../assets/admin/dashboard-dark-zh.png)

### 受限 `.htaccess` 工作台

在 `os.OpenRoot` 沙箱边界内编辑站点 `.htaccess`，集成 **`litehttpd-audit`** 静态安全检查、**`litehttpd-explain`** 请求模拟，以及保存时跨进程 **`policy_epoch`** 即时失效。

![litehttpd-admin .htaccess 工作台（中文）](../../../../assets/admin/htaccess-workbench-zh.png)

### 5D 边缘防御与 `litehttpd-firewalld` 实时封禁管理

实时观测 BotChallenge、ALTCHA v1、RateLimit、AIPolicy 与 RFC 9421 VerifiedBot 拦截态势，并直接通过 `litehttpd-firewalld` Unix Domain Socket 管理 IPv4/IPv6 封禁与解封。

![litehttpd-admin 5D 防御与 firewalld 管理（中文）](../../../../assets/admin/defense-firewalld-zh.png)

### 原子 6 步 OLS 配置编辑器

通过「校验 → 语法检查 → 快照备份 → 原子替换 → 平滑重载 → 健康验证」6 步流水线安全编辑 `httpd_config.conf` 与 `vhconf.conf`，内置历史快照与一键回滚。

![litehttpd-admin 原子 OLS 配置编辑器](../../../../assets/admin/ols-config-en.png)

### 轻量建站向导与 ACME v2 TLS

快速创建静态站点、WordPress 与反向代理虚拟主机，并内置 **ACME v2 HTTP-01** TLS 证书自动签发与续期。

![litehttpd-admin 建站向导（中文）](../../../../assets/admin/sites-zh.png)

## CLI 子命令参考

| 命令 | 说明 |
| :--- | :--- |
| `litehttpd-admin serve [--config <path>]` | 启动 HTTPS/UDS 控制面板守护进程（由 systemd 托管） |
| `litehttpd-admin setup-token [--config <path>]` | 打印当前有效的一次性初始化令牌（仅在完成初始化前可用） |
| `litehttpd-admin reset-setup [--config <path>]` | 重新启用初始化流程或解除多次输错导致的锁定 |
| `litehttpd-admin reset-password [--config <path>] [--user admin]` | 在 root 终端本地重置管理员密码 |
| `litehttpd-admin takeover-7080 [--config <path>] [--revert]` | 显式接管旧版 `admin_php` 的 `7080` 端口，或加 `--revert` 恢复备份 |
| `litehttpd-admin status [--config <path>]` | 查看版本、内嵌 UI 状态与运行状态 |
| `litehttpd-admin version` | 打印构建版本、Go 版本与 `release_webui` 标记 |

更多运维命令行工具（含 `litehttpd-audit --ols-config`、`litehttpd-explain`、`litehttpd-policy`、`litehttpd-firewalld`）请查阅 [CLI 运维工具链](/zh/ols/cli-tools/)。

## 安全架构

| 层级 | 防护机制 |
| :--- | :--- |
| **运行时与依赖** | 纯标准库 Go `1.27.5`（零 `require` 依赖）、`CGO_ENABLED=0` 静态 ELF、禁止 shell 拼接（固定白名单 `exec.CommandContext`） |
| **本地 IPC 鉴权** | Unix Domain Socket 上强制校验 `SO_PEERCRED` 对端身份 |
| **文件系统隔离** | `os.OpenRoot` 路径边界约束，彻底杜绝编辑虚拟主机与配置时的符号链接逃逸与目录穿越 |
| **认证与会话** | PBKDF2-SHA256（`600,000` 次迭代）、终端专用一次性初始化令牌（绝不走 URL）、失败锁定与本地重置机制 |
| **浏览器防护** | 双提交 CSRF 校验、严格 Origin/Content-Type 检查、内嵌 `< 67 KB` gzip SPA（零外部 CDN） |
| **系统级加固** | systemd `ProtectSystem=strict` 沙箱；已在 **`SELinux Enforcing`** 模式下实测通过（**0 AVC 拒绝**） |

## 方案对比：`litehttpd-admin` vs 旧版 OLS WebAdmin vs LLStack v2.0

| 特性 | `litehttpd-admin`（`v3.0.0`） | 旧版 OLS WebAdmin | [LLStack v2.0](https://www.llstack.com/) |
| :--- | :--- | :--- | :--- |
| **运行时** | 纯标准库 Go `1.27.5`（零 PHP） | 内置 `admin_php`（PHP） | 纯 Go 双进程权限分离 |
| **体量** | 单静态 ELF + `< 67 KB` gzip UI | PHP 运行时 + 大量脚本文件 | 全栈服务器管理面板 |
| **实时 SHM CL0–CL9 SSE** | 支持 | 不支持 | 支持 |
| **`.htaccess` 工作台与审计/模拟** | 支持（即时 `policy_epoch` 失效） | 不支持 | 支持 |
| **`litehttpd-firewalld` 实时封禁** | 支持（UDS） | 不支持 | 支持 |
| **原子 6 步配置回滚** | 支持 | 手动 | 支持 |
| **ACME v2 HTTP-01 TLS** | 内置 | 手动 | 内置 |
| **数据库 / 多版本 PHP / 容灾 / MCP** | 不涉及（专注轻量 Web 管理） | 不支持 | 支持（PostgreSQL、MariaDB、WordPress 工具箱、加密容灾、26 个 MCP 工具） |
| **适用场景** | 轻量单机 LiteHTTPD/OLS 运维 | 旧版兼容 | 全栈企业级 Linux 托管 |

如需数据库、多版本 PHP、加密容灾与 MCP 调度等完整服务器面板能力，请参阅 [控制面板](/zh/ols/control-panels/)。
