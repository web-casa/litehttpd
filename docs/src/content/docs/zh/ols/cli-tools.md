---
title: CLI 运维工具链
description: LiteHTTPD RPM 与 DEB 包随附的 6 款零外部依赖运营命令行工具完整说明。
---

无论是 `openlitespeed-litehttpd`（Full）还是 `litehttpd`（Thin）的 RPM / DEB 包，都会将 **6 款运维 CLI 工具** 安装到 `/usr/local/lsws/bin/` 并软链至 `/usr/bin/`：

| 工具 | 实现语言 | 核心用途 |
| :--- | :--- | :--- |
| `litehttpd-explain` | C11 + Rust `litehttpd-core` | 离线 `.htaccess` 策略模拟器与 CI 断言工具（零 OLS 运行时、零网络 I/O） |
| `litehttpd-audit` | 纯 `std` Rust | 递归 `.htaccess` 兼容性与安全审计工具（支持 `text` / `json` / `sarif` 输出） |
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

## 2. `litehttpd-audit` — 迁移与安全审计器

```bash
# 输出 SARIF 报告接入 GitHub Code Scanning
litehttpd-audit --format sarif /var/www/html > litehttpd-audit.sarif

# 严格模式：遇到不支持指令或容器错误返回非零退出码
litehttpd-audit --strict /var/www/html/.htaccess
```

## 3. `litehttpd-policy` — Ed25519 与 RFC 9421 签名

详细密钥生成、签名、清单生成与校验流程请参阅 [策略完整性签名](/zh/directives/policy-integrity/) 与 [RFC 9421 爬虫验签](/zh/directives/verified-bot-auth/)。

## 4. `litehttpd-firewalld` — 防火墙联动与指标导出

默认不自启（需手动 `systemctl enable --now litehttpd-firewalld` 开启），同时提供无依赖 SHM 指标读取：

```bash
litehttpd-firewalld metrics --prometheus
litehttpd-firewalld metrics --json
```

另请参阅 [防火墙集成](/zh/ols/firewall/) 与 [监控指标](/zh/ols/metrics/)。
