---
title: CLI 运维工具链
description: LiteHTTPD RPM 与 DEB 包随附的 6 款零外部依赖运营命令行工具完整说明。
---

无论是 `openlitespeed-litehttpd`（Full）还是 `litehttpd`（Thin）的 RPM / DEB 包，都会将 **6 款运维 CLI 工具** 安装到 `/usr/local/lsws/bin/` 并软链至 `/usr/bin/`：

| 工具 | 实现语言 | 核心用途 |
| :--- | :--- | :--- |
| `litehttpd-explain` | C11 + Rust `litehttpd-core` | 离线 `.htaccess` 策略模拟器与 CI 断言工具（零 OLS 运行时、零网络 I/O） |
| `litehttpd-audit` | 纯 `std` Rust | 递归 `.htaccess` 与作用域受限的 OLS/WordPress 配置审计工具（`--ols-config`，支持 `text` / `json` / `sarif`） |
| `litehttpd-policy` | 纯 `std` Rust | Ed25519 `.htaccess` 策略签名（`keygen`/`sign`/`verify`/`manifest-gen`）与 RFC 9421 爬虫签名（`bot-keygen`/`bot-sign`/`bot-verify-bundle`） |
| `litehttpd-firewalld` | 纯 `std` Rust | 可选权限隔离防火墙封禁守护进程（`nftables`/`iptables`）及 Prometheus/JSON SHM 指标导出器 |
| `litehttpd-confconv` | C11 | Apache `httpd.conf` 转 OpenLiteSpeed `httpd_config.conf` / `vhconf.conf` 转换器 |
| `litehttpd-update-verified-bots` | Shell | `/etc/litehttpd/verified-bots.conf` 官方爬虫 IP 源自动化安全同步脚本 |

## 1. `litehttpd-explain` — 离线策略模拟与 CI 断言

直接链接与线上 `.so` 完全一致的 `litehttpd_core_objs` 与 Rust `litehttpd-core`（内存态 LSIAPI 会话），适合在上线前用 CI 自动回归 `.htaccess`：

```bash
# 断言敏感文件返回 403
litehttpd-explain \
  --root /var/www/html \
  --uri /wp-config.php \
  --expect-status 403

# 离线断言 AI Policy + Verified Bot Auth 结果
# （v3.4.0+ 同时输出 AUTH-08/AUTH-13/HDR-05/REDIRECT-FRAG 等 Apache 2.4 有意差异注释，并支持离线边缘鉴权模拟）
litehttpd-explain \
  --root /var/www/html \
  --uri /articles/2026 \
  --ip 66.249.66.1 \
  --ua "Mozilla/5.0 (compatible; Googlebot/2.1)" \
  --bot-bundle /etc/litehttpd/verified-bots.conf \
  --expect-status 200 \
  --expect-verified-bot googlebot \
  --expect-bot-score-max 0 \
  --format json
```

## 2. `litehttpd-audit` — 迁移、安全与 OLS 配置审计器

```bash
# 输出 SARIF 报告接入 GitHub Code Scanning
litehttpd-audit --format sarif /var/www/html > litehttpd-audit.sarif

# 严格模式：遇到不支持指令或容器错误返回非零退出码
litehttpd-audit --strict /var/www/html/.htaccess

# 审计 OLS httpd_config.conf、关联虚拟主机/管理配置与 WordPress 站点目录（v3.0.0+）
litehttpd-audit --ols-config /usr/local/lsws/conf/httpd_config.conf \
  --server-root /usr/local/lsws \
  --wp-root /var/www/example.com \
  --format text
```

### OLS 与 WordPress 静态审计规则（`--ols-config`）

支持 include 跟踪与路径边界约束，覆盖 `httpd_config.conf`、`vhconf.conf`、`admin_config.conf` 及可选 `--server-root <dir>` / 可重复 `--wp-root <dir>`（输出：`text`、`json`、`sarif`）：

| 规则编号 | 说明 |
| :--- | :--- |
| `LHT-OLS-001` | 多 Worker OLS 下 LSAPI `persistConn=1` 跨进程饥饿风险 |
| `LHT-OLS-002` | 外部处理器 `backlog` 超过 OpenLiteSpeed `100` 钳制上限 |
| `LHT-OLS-003` | 缺失 LiteHTTPD 模块加载或虚拟主机 `.htaccess` 覆盖配置 |
| `LHT-OLS-004` | 旧版 PHP WebAdmin 仍在监听 `7080` 端口（提示建议） |
| `LHT-OLS-005` | OLS 配置引用的显式 `configFile` 或字面 include 文件缺失 |
| `LHT-OLS-006` | OpenLiteSpeed 1.9.6 Gzip / Brotli / Zstd 压缩分级或 CPU 开销优化建议 |
| `LHT-WP-001` | WordPress 开启 `qsCache=1` 但未排除搜索参数（`?s=`） |
| `LHT-WP-002` | WordPress `wp-content/uploads/` PHP 执行防护状态检查 |

## 3. `litehttpd-policy` — Ed25519 与 RFC 9421 签名

详细密钥生成、签名、清单生成与校验流程请参阅 [策略完整性签名](/zh/directives/policy-integrity/) 与 [RFC 9421 爬虫验签](/zh/directives/verified-bot-auth/)。

## 4. `litehttpd-firewalld` — 防火墙联动与指标导出

默认不自启（需手动 `systemctl enable --now litehttpd-firewalld` 开启），同时提供无依赖 SHM 指标读取：

```bash
litehttpd-firewalld metrics --prometheus
litehttpd-firewalld metrics --json

# 动态白名单管理（v3.3.0+，仅管理员）
litehttpd-firewalld allow 203.0.113.10 --note "monitoring" [--force]
litehttpd-firewalld unallow 203.0.113.10
litehttpd-firewalld whitelist [--json]
```

另请参阅 [防火墙集成](/zh/ols/firewall/) 与 [监控指标](/zh/ols/metrics/)。

## 5. `litehttpd-admin` — 零 PHP 控制面板与 Agent CLI（可选独立包）

安装可选独立包 `litehttpd-admin`（`v3.1.0+`）后，可使用以下运维及 **Agent 友好 JSON CLI** 子命令：

```bash
# 面板生命周期与认证管理
sudo litehttpd-admin takeover-7080            # 从旧版 WebAdmin 接管 7080 端口
sudo litehttpd-admin takeover-7080 --revert   # 恢复原版 admin_config.conf 备份
sudo litehttpd-admin setup-token              # 打印一次性初始化令牌
sudo litehttpd-admin reset-setup              # 重新启用初始化或解除锁定
sudo litehttpd-admin reset-password           # 本地重置管理员密码
sudo litehttpd-admin reset-totp --user admin  # 禁用 TOTP 2FA 并跨进程吊销会话（v3.4.0+）
sudo litehttpd-admin status                   # 查看守护进程与内嵌 UI 状态
sudo litehttpd-admin version                  # 查看版本与 release_webui 标记

# Agent 友好 JSON CLI（v3.1.0+）
sudo litehttpd-admin proxy add chat.example.com 127.0.0.1:8080 \
  --profile ai-chat --streaming --https auto --dry-run --json
sudo litehttpd-admin proxy list --json
sudo litehttpd-admin proxy test chat.example.com --sse --json
sudo litehttpd-admin proxy test ws.example.com --ws --json
sudo litehttpd-admin sites list --json
sudo litehttpd-admin doctor --json            # 只读打开存储 + 实时 PQC 与能力探测

# 脱敏配置导出/导入、LSPHP 探测、OpenAPI 与 MCP（v3.2.0 / v3.3.0）
sudo litehttpd-admin config export --out litehttpd-bundle.json
sudo litehttpd-admin config import --file litehttpd-bundle.json --dry-run \
  --credential-policy keep_existing --json
sudo litehttpd-admin php list --json          # 基于 os.OpenRoot + lsphp -v 的安全探测
sudo litehttpd-admin openapi                  # 输出 135 路由 OpenAPI 3.1.0 JSON
sudo litehttpd-admin mcp --read-only=true     # 19 个 MCP 工具（默认 16 只读 + 3 可选写入）
```

完整安装、Paper Grid 工作台视图与安全架构请参阅 [`litehttpd-admin` 使用指南](/zh/ols/admin-panel/)。
